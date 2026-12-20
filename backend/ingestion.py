
import json
from pathlib import Path


# Locate the generated security events
EVENTS_FILE = (
    Path(__file__).resolve().parent.parent
    / "data"
    / "synthetic"
    / "events.jsonl"
)


def ingest_events():
    """Read and validate security events."""

    events = []

    print("Starting event ingestion...")

    with open(EVENTS_FILE, "r", encoding="utf-8") as file:

        for line_number, line in enumerate(file, start=1):

            try:
                event = json.loads(line)

                # Basic event validation
                required_fields = [
                    "timestamp",
                    "event_id",
                    "source",
                    "event_type",
                    "username",
                    "source_ip",
                    "suspicious"
                ]

                if not all(field in event for field in required_fields):
                    print(f"Invalid event at line {line_number}")
                    continue

                events.append(event)

            except json.JSONDecodeError:
                print(f"Invalid JSON at line {line_number}")

    print("Event ingestion completed!")
    print(f"Total events ingested: {len(events)}")

    return events


if __name__ == "__main__":
    events = ingest_events()
