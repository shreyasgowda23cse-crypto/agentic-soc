
import json
from pathlib import Path


# Original security event database (read-only)
EVENTS_FILE = (
    Path(__file__).resolve().parent.parent
    / "data"
    / "synthetic"
    / "events.jsonl"
)

MAX_RESULTS = 50


def _load_events():
    """Load events while preserving their original JSONL line numbers."""

    if not EVENTS_FILE.exists():
        raise FileNotFoundError("Security events file not found.")

    events = []

    with open(EVENTS_FILE, "r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):

            try:
                event = json.loads(line)

                required_fields = [
                    "timestamp",
                    "event_id",
                    "source",
                    "event_type",
                    "username",
                    "source_ip",
                    "suspicious"
                ]

                if not isinstance(event, dict):
                    continue

                if not all(field in event for field in required_fields):
                    continue

                events.append({
                    "event": event,
                    "evidence_line": line_number
                })

            except (json.JSONDecodeError, TypeError):
                continue

    return events


def _validate_text(value, field_name):
    """Validate search input."""

    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string.")

    value = value.strip()

    if not value or len(value) > 255:
        raise ValueError(f"Invalid {field_name}.")

    return value


def _validate_event_id(event_id):
    """Validate event identifier."""

    try:
        event_id = int(event_id)
    except (ValueError, TypeError):
        raise ValueError("event_id must be an integer.")

    if event_id < 0:
        raise ValueError("Invalid event_id.")

    return event_id


def _validate_limit(limit):
    """Keep tool responses bounded."""

    try:
        limit = int(limit)
    except (ValueError, TypeError):
        raise ValueError("Limit must be an integer.")

    return max(1, min(limit, MAX_RESULTS))


def _event_record(record):
    """Return event data with its original evidence reference."""

    return {
        "event": record["event"],
        "evidence": {
            "file": "data/synthetic/events.jsonl",
            "line": record["evidence_line"],
            "event_id": record["event"]["event_id"]
        }
    }


def get_alert_details(event_id):
    """
    Retrieve an alert using its original event ID.

    Only events detected by the existing detection rules
    are returned as alerts.
    """

    from backend.detection import detect_threats

    event_id = _validate_event_id(event_id)

    records = _load_events()

    for record in records:

        event = record["event"]

        if event["event_id"] == event_id:

            alerts = detect_threats([event])

            if not alerts:
                return {
                    "success": False,
                    "message": "Event exists but is not a detected alert."
                }

            return {
                "success": True,
                "alert": alerts[0],
                "evidence": _event_record(record)["evidence"]
            }

    return {
        "success": False,
        "message": "Event ID not found."
    }


def search_user_events(username, limit=20):
    """Find security events associated with a username."""

    username = _validate_text(username, "username")
    limit = _validate_limit(limit)

    records = _load_events()

    matches = [
        _event_record(record)
        for record in records
        if record["event"]["username"].casefold()
        == username.casefold()
    ]

    return {
        "success": True,
        "username": username,
        "total_matches": len(matches),
        "returned": min(len(matches), limit),
        "events": matches[:limit]
    }


def search_ip_events(source_ip, limit=20):
    """Find security events associated with a source IP."""

    source_ip = _validate_text(source_ip, "source_ip")
    limit = _validate_limit(limit)

    records = _load_events()

    matches = [
        _event_record(record)
        for record in records
        if record["event"]["source_ip"] == source_ip
    ]

    return {
        "success": True,
        "source_ip": source_ip,
        "total_matches": len(matches),
        "returned": min(len(matches), limit),
        "events": matches[:limit]
    }


def get_event_evidence(event_id):
    """Retrieve the original event and its JSONL line reference."""

    event_id = _validate_event_id(event_id)

    records = _load_events()

    for record in records:

        if record["event"]["event_id"] == event_id:
            return {
                "success": True,
                **_event_record(record)
            }

    return {
        "success": False,
        "message": "Evidence not found."
    }


# Allowlisted tools available to the triage agent.
# The model cannot execute arbitrary Python functions.

TOOL_FUNCTIONS = {
    "get_alert_details": get_alert_details,
    "search_user_events": search_user_events,
    "search_ip_events": search_ip_events,
    "get_event_evidence": get_event_evidence
}


def execute_tool(tool_name, arguments):
    """Execute only approved read-only investigation tools."""

    if tool_name not in TOOL_FUNCTIONS:
        return {
            "success": False,
            "error": "Tool is not permitted."
        }

    if not isinstance(arguments, dict):
        return {
            "success": False,
            "error": "Tool arguments must be an object."
        }

    try:
        result = TOOL_FUNCTIONS[tool_name](**arguments)
        return result

    except (ValueError, TypeError) as error:
        return {
            "success": False,
            "error": str(error)
        }

    except Exception:
        return {
            "success": False,
            "error": "Investigation tool failed."
        }
