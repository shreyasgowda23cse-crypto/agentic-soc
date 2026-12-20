
from backend.ingestion import ingest_events


def detect_threats(events):
    alerts = []

    print("Starting threat detection...")

    for event in events:
        event_type = event.get("event_type")

        if event_type == "login_failed":
            alerts.append({
                "severity": "HIGH",
                "threat": "Failed Login Attempt",
                "username": event.get("username"),
                "source_ip": event.get("source_ip"),
                "timestamp": event.get("timestamp")
            })

        elif (
            event_type == "privilege_escalation"
            and event.get("suspicious") is True
        ):
            alerts.append({
                "severity": "CRITICAL",
                "threat": "Privilege Escalation",
                "username": event.get("username"),
                "source_ip": event.get("source_ip"),
                "timestamp": event.get("timestamp")
            })

        elif (
            event_type == "powershell_execution"
            and event.get("suspicious") is True
        ):
            alerts.append({
                "severity": "HIGH",
                "threat": "Suspicious PowerShell Execution",
                "username": event.get("username"),
                "source_ip": event.get("source_ip"),
                "timestamp": event.get("timestamp")
            })

    print("Threat detection completed.")
    print(f"Total alerts detected: {len(alerts)}")

    return alerts


if __name__ == "__main__":
    events = ingest_events()
    alerts = detect_threats(events)
