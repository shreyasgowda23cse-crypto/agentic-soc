
from backend.ingestion import ingest_events


def detect_threats(events):
    """Identify suspicious security events."""

    alerts = []

    print("Starting threat detection...")

    for event in events:

        event_type = event["event_type"]

        # Rule 1: Failed login detection
        if event_type == "login_failed":
            alerts.append({
                "severity": "HIGH",
                "threat": "Failed Login Attempt",
                "username": event["username"],
                "source_ip": event["source_ip"],
                "timestamp": event["timestamp"]
            })

        # Rule 2: Privilege escalation detection
        elif event_type == "privilege_escalation":
            alerts.append({
                "severity": "CRITICAL",
                "threat": "Privilege Escalation",
                "username": event["username"],
                "source_ip": event["source_ip"],
                "timestamp": event["timestamp"]
            })

        # Rule 3: Suspicious PowerShell execution
        elif (
            event_type == "powershell_execution"
            and event["suspicious"]
        ):
            alerts.append({
                "severity": "HIGH",
                "threat": "Suspicious PowerShell Execution",
                "username": event["username"],
                "source_ip": event["source_ip"],
                "timestamp": event["timestamp"]
            })

    print("Threat detection completed!")
    print(f"Total alerts detected: {len(alerts)}")

    return alerts


if __name__ == "__main__":

    events = ingest_events()

    alerts = detect_threats(events)
