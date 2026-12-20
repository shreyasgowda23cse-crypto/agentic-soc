import logging

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

from backend.ingestion import ingest_events

logger = logging.getLogger("soc.detection")


# --------------------------------------------------
# RULE SETTINGS
# --------------------------------------------------

BRUTE_FORCE_THRESHOLD = 5                    # failures in one burst
BRUTE_FORCE_GAP = timedelta(minutes=10)      # gap that ends a burst

SUCCESS_WINDOW = timedelta(minutes=30)       # success after a burst

SUCCESS_TYPES = {"login_success", "login_successful", "successful_login"}

COMMAND_FIELDS = ("command_line", "command", "details", "script", "message")

POWERSHELL_INDICATORS = (
    "-enc", "-encodedcommand", "frombase64string", "downloadstring",
    "downloadfile", "invoke-expression", "iex ", "-nop", "-w hidden",
    "-windowstyle hidden", "bypass", "invoke-webrequest", "net.webclient"
)

PRIVILEGE_INDICATORS = (
    "/add", "localgroup administrators", "useradd", "adduser",
    "usermod -ag sudo", "net user"
)



# --------------------------------------------------
# HELPERS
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


def _alert(severity, threat, event, rule_id, **extra):
    alert = {
        "severity": severity,
        "threat": threat,
        "rule_id": rule_id,
        "event_id": event.get("event_id"),
        "username": event.get("username"),
        "source_ip": event.get("source_ip"),
        "timestamp": event.get("timestamp")
    }
    alert.update(extra)

    return alert


def _command_text(event):
    parts = [str(event[field]) for field in COMMAND_FIELDS if event.get(field)]
    return " ".join(parts).lower()


def _powershell_matches(event):
    text = _command_text(event)

    if text:
        return any(indicator in text for indicator in POWERSHELL_INDICATORS)

    # No command text recorded: fall back to the data's own flag.
    return event.get("suspicious") is True



def _privilege_matches(event):
    text = _command_text(event)

    if text:
        return any(indicator in text for indicator in PRIVILEGE_INDICATORS)

    # No command text recorded: fall back to the data's own flag.
    return event.get("suspicious") is True


def _bursts(failures):
    """Split time-sorted failures into bursts separated by quiet gaps."""

    burst = []


    for item in failures:
        if burst and item[0] - burst[-1][0] > BRUTE_FORCE_GAP:
            yield burst
            burst = []

        burst.append(item)

    if burst:
        yield burst


# --------------------------------------------------
# DETECTION
# --------------------------------------------------


def detect_threats(events):
    alerts = []
    failures = defaultdict(list)
    successes = defaultdict(list)

    for event in events:
        event_type = event.get("event_type")
        stamp = _parse_ts(event.get("timestamp"))
        source_ip = event.get("source_ip")

        if event_type == "login_failed":
            if stamp and source_ip:
                failures[source_ip].append((stamp, event))

        elif event_type in SUCCESS_TYPES:
            if stamp and source_ip:

                successes[source_ip].append((stamp, event))

        elif event_type == "privilege_escalation":
            if _privilege_matches(event):
                alerts.append(_alert(
                    "CRITICAL", "Privilege Escalation", event, "PRIV-001"
                ))

        elif event_type == "powershell_execution":
            if _powershell_matches(event):
                alerts.append(_alert(
                    "HIGH", "Suspicious PowerShell Execution", event,
                    "PS-001"
                ))

    for source_ip, items in failures.items():

        items.sort(key=lambda item: item[0])

        for burst in _bursts(items):
            if len(burst) < BRUTE_FORCE_THRESHOLD:
                continue

            first_stamp, first_event = burst[0]
            last_stamp, last_event = burst[-1]

            users = Counter(
                str(event.get("username")) for _, event in burst
            )

            trigger = dict(last_event)
            trigger["username"] = users.most_common(1)[0][0]


            alerts.append(_alert(
                "HIGH", "Brute Force Login Attempts", trigger, "AUTH-001",
                failed_attempts=len(burst),
                first_event_id=first_event.get("event_id"),
                window_start=first_event.get("timestamp"),
                window_end=last_event.get("timestamp")
            ))

            for success_stamp, success in sorted(
                successes.get(source_ip, []), key=lambda item: item[0]
            ):
                if last_stamp < success_stamp <= last_stamp + SUCCESS_WINDOW:
                    alerts.append(_alert(
                        "CRITICAL",
                        "Successful Login After Brute Force",
                        success, "AUTH-002",

                        failed_attempts=len(burst),
                        first_event_id=first_event.get("event_id"),
                        window_start=first_event.get("timestamp"),
                        window_end=last_event.get("timestamp")
                    ))
                    break

    alerts.sort(key=lambda alert: str(alert.get("timestamp")), reverse=True)

    logger.info("Threat detection completed: %d alerts", len(alerts))

    return alerts


if __name__ == "__main__":
    for item in detect_threats(ingest_events())[:20]:

        print(item)