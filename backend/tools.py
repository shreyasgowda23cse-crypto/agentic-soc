import ipaddress
import json
import os
import sqlite3
import threading

from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent

EVENTS_FILE = Path(
    os.getenv(
        "SOC_EVENTS_FILE",
        str(PROJECT_ROOT / "data" / "synthetic" / "events.jsonl")
    )
)

try:
    EVIDENCE_LABEL = EVENTS_FILE.relative_to(PROJECT_ROOT).as_posix()
except ValueError:
    EVIDENCE_LABEL = str(EVENTS_FILE)

BAD_IP_FILE = PROJECT_ROOT / "data" / "threat_intel" / "known_bad_ips.txt"

MAX_RESULTS = 50

REQUIRED_FIELDS = (
    "timestamp",
    "event_id",
    "source",
    "event_type",
    "username",
    "source_ip",
    "suspicious"
)

PROCESS_FIELDS = (
    "process",
    "process_name",
    "parent_process",
    "pid",
    "parent_pid",
    "command_line",
    "image"
)


# --------------------------------------------------
# TIME HELPER
# --------------------------------------------------

def _parse_ts(value):
    if not isinstance(value, str):
        return None

    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)

    return parsed


# --------------------------------------------------
# EVENT LOADING (cached until the file changes)
# --------------------------------------------------

_cache = {"mtime": None, "records": [], "by_id": {}, "skipped": 0}
_cache_lock = threading.Lock()


def _load_events():
    """Load events while keeping their original JSONL line numbers."""

    if not EVENTS_FILE.exists():
        raise FileNotFoundError("Security events file not found.")

    mtime = EVENTS_FILE.stat().st_mtime

    with _cache_lock:
        if _cache["mtime"] == mtime:
            return _cache["records"]

        records = []
        by_id = {}
        skipped = 0

        with open(EVENTS_FILE, "r", encoding="utf-8") as file:
            for line_number, line in enumerate(file, start=1):
                try:
                    event = json.loads(line)
                except (json.JSONDecodeError, TypeError):
                    skipped += 1
                    continue

                if (
                    not isinstance(event, dict)
                    or not all(field in event for field in REQUIRED_FIELDS)
                ):
                    skipped += 1
                    continue

                record = {
                    "event": event,
                    "evidence_line": line_number,
                    "ts": _parse_ts(event.get("timestamp"))
                }

                records.append(record)
                by_id.setdefault(event["event_id"], record)

        _cache.update(
            mtime=mtime,
            records=records,
            by_id=by_id,
            skipped=skipped
        )

        return records


def event_stats():
    """Summary used by the health page."""

    records = _load_events()
    stamps = [record["event"]["timestamp"] for record in records]

    return {
        "file": EVIDENCE_LABEL,
        "events": len(records),
        "skipped_lines": _cache["skipped"],
        "first_timestamp": min(stamps) if stamps else None,
        "last_timestamp": max(stamps) if stamps else None
    }


# --------------------------------------------------
# VALIDATION
# --------------------------------------------------

def _validate_text(value, field_name):
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string.")

    value = value.strip()

    if not value or len(value) > 255:
        raise ValueError(f"Invalid {field_name}.")

    return value


def _validate_event_id(event_id):
    try:
        event_id = int(event_id)
    except (ValueError, TypeError):
        raise ValueError("event_id must be an integer.")

    if event_id < 0:
        raise ValueError("Invalid event_id.")

    return event_id


def _validate_limit(limit):
    try:
        limit = int(limit)
    except (ValueError, TypeError):
        raise ValueError("Limit must be an integer.")

    return max(1, min(limit, MAX_RESULTS))


def _validate_minutes(minutes):
    try:
        minutes = int(minutes)
    except (ValueError, TypeError):
        raise ValueError("minutes must be an integer.")

    return max(1, min(minutes, 120))


def _event_record(record):
    return {
        "event": record["event"],
        "evidence": {
            "file": EVIDENCE_LABEL,
            "line": record["evidence_line"],
            "event_id": record["event"]["event_id"]
        }
    }


# --------------------------------------------------
# TOOLS (all read-only)
# --------------------------------------------------

def get_alert_details(event_id):
    """Return the event that triggered an alert, with its log line."""

    event_id = _validate_event_id(event_id)
    _load_events()

    record = _cache["by_id"].get(event_id)

    if record is None:
        return {"success": False, "message": "Event ID not found."}

    return {"success": True, **_event_record(record)}


def get_event_evidence(event_id):
    """Return the original event and its JSONL line reference."""

    event_id = _validate_event_id(event_id)
    _load_events()

    record = _cache["by_id"].get(event_id)

    if record is None:
        return {"success": False, "message": "Evidence not found."}

    return {"success": True, **_event_record(record)}


def search_user_events(username, limit=20):
    """Find security events for a username."""

    username = _validate_text(username, "username")
    limit = _validate_limit(limit)

    matches = [
        _event_record(record)
        for record in _load_events()
        if str(record["event"]["username"]).casefold() == username.casefold()
    ]

    return {
        "success": True,
        "username": username,
        "total_matches": len(matches),
        "returned": min(len(matches), limit),
        "events": matches[:limit]
    }


def search_ip_events(source_ip, limit=20):
    """Find security events for a source IP."""

    source_ip = _validate_text(source_ip, "source_ip")
    limit = _validate_limit(limit)

    matches = [
        _event_record(record)
        for record in _load_events()
        if record["event"]["source_ip"] == source_ip
    ]

    return {
        "success": True,
        "source_ip": source_ip,
        "total_matches": len(matches),
        "returned": min(len(matches), limit),
        "events": matches[:limit]
    }


def _events_in_window(center, minutes, matcher, limit):
    window = timedelta(minutes=minutes)
    start, end = center - window, center + window

    matches = [
        record for record in _load_events()
        if record["ts"] is not None
        and start <= record["ts"] <= end
        and matcher(record["event"])
    ]

    # Keep the events closest to the alert, then show them in time order.
    matches.sort(key=lambda record: abs(record["ts"] - center))
    chosen = sorted(matches[:limit], key=lambda record: record["ts"])

    return start, end, len(matches), chosen


def search_around_alert(
    timestamp,
    minutes=10,
    username=None,
    source_ip=None,
    limit=30
):
    """Log search around the alert time for the same user or source IP."""

    center = _parse_ts(timestamp)

    if center is None:
        raise ValueError("Alert timestamp is missing or invalid.")

    minutes = _validate_minutes(minutes)
    limit = _validate_limit(limit)

    user_key = str(username).casefold() if username else None

    def matcher(event):
        same_ip = bool(source_ip) and event["source_ip"] == source_ip
        same_user = (
            user_key is not None
            and str(event["username"]).casefold() == user_key
        )
        return same_ip or same_user

    start, end, total, chosen = _events_in_window(
        center, minutes, matcher, limit
    )

    return {
        "success": True,
        "window_start": start.isoformat(),
        "window_end": end.isoformat(),
        "total_matches": total,
        "returned": len(chosen),
        "events": [_event_record(record) for record in chosen]
    }


def process_tree(timestamp, username, minutes=15, limit=30):
    """Process activity for the alert's user around the alert time."""

    center = _parse_ts(timestamp)

    if center is None:
        raise ValueError("Alert timestamp is missing or invalid.")

    username = _validate_text(username, "username")
    minutes = _validate_minutes(minutes)
    limit = _validate_limit(limit)

    def matcher(event):
        return (
            str(event["username"]).casefold() == username.casefold()
            and any(event.get(field) for field in PROCESS_FIELDS)
        )

    start, end, total, chosen = _events_in_window(
        center, minutes, matcher, limit
    )

    result = {
        "success": True,
        "window_start": start.isoformat(),
        "window_end": end.isoformat(),
        "total_matches": total,
        "returned": len(chosen),
        "events": [_event_record(record) for record in chosen]
    }

    if not chosen:
        result["note"] = (
            "No process fields were recorded for this user in this window."
        )

    return result


def ip_reputation(source_ip):
    """Check an IP against the local known-bad list. Nothing leaves the machine."""

    source_ip = _validate_text(source_ip, "source_ip")

    try:
        address = ipaddress.ip_address(source_ip)
    except ValueError:
        raise ValueError("source_ip is not a valid IP address.")

    result = {
        "success": True,
        "source_ip": source_ip,
        "is_private": address.is_private,
        "listed": False,
        "category": None,
        "note": None
    }

    if not BAD_IP_FILE.exists():
        result["note"] = "Local reputation list not found; no reputation data."
        return result

    entries = 0

    with open(BAD_IP_FILE, "r", encoding="utf-8") as file:
        for raw in file:
            line = raw.strip()

            if not line or line.startswith("#"):
                continue

            entries += 1
            parts = [part.strip() for part in line.split(",", 2)]

            if parts[0] == source_ip:
                result["listed"] = True
                result["category"] = parts[1] if len(parts) > 1 else "unspecified"
                result["note"] = parts[2] if len(parts) > 2 else None

    result["list_entries"] = entries

    return result


def lookup_past_cases(username, source_ip, exclude_case_id=None, limit=5):
    """Earlier cases involving the same user or source IP."""

    from backend import case_store

    limit = max(1, min(int(limit), 10))
    user_key = str(username).casefold() if username else None

    try:
        with closing(case_store._connect()) as connection:
            rows = connection.execute(
                "SELECT data FROM cases ORDER BY created_at DESC LIMIT 300"
            ).fetchall()
    except sqlite3.Error as error:
        return {"success": False, "error": f"Case database error: {error}"}

    cases = []

    for row in rows:
        case = json.loads(row["data"])
        alert = case.get("alert") or {}

        if case.get("case_id") == exclude_case_id:
            continue

        same_user = (
            user_key is not None
            and str(alert.get("username", "")).casefold() == user_key
        )
        same_ip = bool(source_ip) and alert.get("source_ip") == source_ip

        if not (same_user or same_ip):
            continue

        review = case.get("analyst_review") or {}
        assessment = case.get("ai_assessment") or {}

        cases.append({
            "case_id": case.get("case_id"),
            "created_at": case.get("created_at"),
            "threat": alert.get("threat"),
            "case_status": case.get("case_status", "open"),
            "analyst_verdict": review.get("verdict"),
            "ai_verdict": assessment.get("verdict")
        })

        if len(cases) >= limit:
            break

    return {"success": True, "total_matches": len(cases), "cases": cases}


# Allowlisted tools. The model cannot run anything else.

TOOL_FUNCTIONS = {
    "get_alert_details": get_alert_details,
    "search_user_events": search_user_events,
    "search_ip_events": search_ip_events,
    "get_event_evidence": get_event_evidence,
    "search_around_alert": search_around_alert,
    "process_tree": process_tree,
    "ip_reputation": ip_reputation,
    "lookup_past_cases": lookup_past_cases
}


def execute_tool(tool_name, arguments):
    """Execute only approved read-only investigation tools."""

    if tool_name not in TOOL_FUNCTIONS:
        return {"success": False, "error": "Tool is not permitted."}

    if not isinstance(arguments, dict):
        return {"success": False, "error": "Tool arguments must be an object."}

    try:
        return TOOL_FUNCTIONS[tool_name](**arguments)

    except (ValueError, TypeError) as error:
        return {"success": False, "error": str(error)}

    except Exception:
        return {"success": False, "error": "Investigation tool failed."}