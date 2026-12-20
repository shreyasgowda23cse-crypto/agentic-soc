
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

# Generate 20,000 security events
TOTAL_EVENTS = 20000

# Save events in this file
OUTPUT_FILE = Path(__file__).parent / "events.jsonl"

# Security event types
EVENT_TYPES = [
    "login_success",
    "login_failed",
    "ssh_login",
    "powershell_execution",
    "file_access",
    "privilege_escalation",
    "network_connection",
    "process_execution"
]

# Sample users
USERS = [
    "admin",
    "john",
    "alice",
    "bob",
    "system",
    "guest"
]

# Sample IP addresses
IP_ADDRESSES = [
    "192.168.1.10",
    "192.168.1.20",
    "192.168.1.30",
    "10.0.0.15",
    "185.199.108.1"
]

def generate_event():
    """Generate one synthetic security event."""

    is_suspicious = random.random() < 0.05

    if is_suspicious:
        event_type = random.choice([
            "login_failed",
            "privilege_escalation",
            "powershell_execution"
        ])
    else:
        event_type = random.choice(EVENT_TYPES)

    event = {
        "timestamp": (
            datetime.now(timezone.utc)
            - timedelta(seconds=random.randint(0, 86400))
        ).isoformat(),
        "event_id": random.randint(100000, 999999),
        "source": random.choice(["Linux", "Windows"]),
        "event_type": event_type,
        "username": random.choice(USERS),
        "source_ip": random.choice(IP_ADDRESSES),
        "suspicious": is_suspicious
    }

    return event


def main():
    print("Starting security event generation...")

    with open(OUTPUT_FILE, "w", encoding="utf-8") as file:
        for i in range(TOTAL_EVENTS):
            event = generate_event()
            file.write(json.dumps(event) + "\n")

    print(f"Successfully generated {TOTAL_EVENTS} events.")
    print(f"Saved to: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
