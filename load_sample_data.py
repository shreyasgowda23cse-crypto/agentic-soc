
import hashlib
import json
import uuid

from datetime import datetime, timezone
from pathlib import Path

from backend.case_store import (
    initialize_storage,
    get_incident_case,
    save_incident_case,
    storage_health,
)


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parent

EVENTS_FILE = (
    PROJECT_ROOT
    / "data"
    / "synthetic"
    / "events.jsonl"
)

SAMPLE_COUNT = 3

SAMPLE_NAMESPACE = uuid.UUID(
    "a81d7e9b-efb4-4d18-9d53-74f4e9c21a61"
)


# --------------------------------------------------
# HELPERS
# --------------------------------------------------

def current_timestamp():
    return datetime.now(timezone.utc).isoformat()


def file_hash(path):
    digest = hashlib.sha256()

    with open(path, "rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)

    return digest.hexdigest()


def load_suspicious_events():

    if not EVENTS_FILE.exists():
        raise FileNotFoundError(
            f"Synthetic event dataset not found: {EVENTS_FILE}"
        )

    events = []

    required_fields = {
        "timestamp",
        "event_id",
        "source",
        "event_type",
        "username",
        "source_ip",
        "suspicious",
    }

    with open(EVENTS_FILE, "r", encoding="utf-8") as file:

        for line_number, line in enumerate(file, start=1):

            try:
                event = json.loads(line)

            except json.JSONDecodeError:
                continue

            if not isinstance(event, dict):
                continue

            if not required_fields.issubset(event):
                continue

            if event["suspicious"] is not True:
                continue

            if not isinstance(event["event_id"], int):
                continue

            events.append({
                "event": event,
                "line_number": line_number,
            })

            if len(events) >= SAMPLE_COUNT:
                break

    return events


# --------------------------------------------------
# BUILD SAMPLE CASE
# --------------------------------------------------

def build_sample_case(event_record):

    event = event_record["event"]

    line_number = event_record["line_number"]

    case_id = str(
        uuid.uuid5(
            SAMPLE_NAMESPACE,
            f"synthetic-event-{event['event_id']}-{line_number}",
        )
    )

    evidence = {
        "file": "data/synthetic/events.jsonl",
        "line": line_number,
        "event_id": event["event_id"],
    }

    return {
        "case_id": case_id,

        "created_at": current_timestamp(),

        "status": "sample",

        "case_status": "open",

        "alert": {
            "severity": "SAMPLE",
            "threat": event["event_type"].replace("_", " ").title(),
            "username": event["username"],
            "source_ip": event["source_ip"],
            "timestamp": event["timestamp"],
        },

        "model": "not-run",

        "investigation_summary": (
            "Sample incident generated from a synthetic security "
            "event marked suspicious. No AI investigation was performed."
        ),

        "reasoning_summary": (
            "This is demonstration data. An analyst should investigate "
            "the referenced event before making a security determination."
        ),

        "tool_calls": [],

        "tool_results": [],

        "evidence_refs": [evidence],

        "error": None,

        "sample_data": True,

        "sample_source": "synthetic_events",
    }


# --------------------------------------------------
# LOAD SAMPLE DATA
# --------------------------------------------------

def load_sample_data():

    print("\n=== AGENTIC SOC SAMPLE DATA LOADER ===")

    # Capture original dataset integrity.
    original_events_hash = file_hash(EVENTS_FILE)

    # Initialize existing storage safely.
    storage_path = initialize_storage()

    initial_health = storage_health()

    if not initial_health["success"]:
        raise RuntimeError("Incident storage is unavailable.")

    original_case_count = initial_health["total_cases"]

    print(f"Storage: {storage_path}")
    print(f"Existing cases: {original_case_count}")

    # Select actual suspicious synthetic events.
    event_records = load_suspicious_events()

    if not event_records:
        raise RuntimeError(
            "No valid suspicious synthetic events found. "
            "No sample cases were created."
        )

    inserted = 0
    skipped = 0

    for event_record in event_records:

        sample_case = build_sample_case(event_record)

        case_id = sample_case["case_id"]

        # Never overwrite an existing case.
        existing = get_incident_case(case_id)

        if existing["success"]:
            skipped += 1

            print(f"SKIPPED existing sample: {case_id}")

            continue

        result = save_incident_case(sample_case)

        if not result["success"]:
            raise RuntimeError(
                f"Could not save sample case: {case_id}"
            )

        # Verify persistence immediately.
        verification = get_incident_case(case_id)

        if not verification["success"]:
            raise RuntimeError(
                f"Sample case persistence failed: {case_id}"
            )

        saved_case = verification["case"]

        if saved_case.get("sample_data") is not True:
            raise RuntimeError(
                f"Sample marker verification failed: {case_id}"
            )

        inserted += 1

        print(f"CREATED sample case: {case_id}")

    # Verify original synthetic dataset was not modified.
    final_events_hash = file_hash(EVENTS_FILE)

    if original_events_hash != final_events_hash:
        raise RuntimeError(
            "Synthetic event dataset integrity verification failed."
        )

    # Verify final storage.
    final_health = storage_health()

    if not final_health["success"]:
        raise RuntimeError("Final storage health check failed.")

    expected_total = original_case_count + inserted

    if final_health["total_cases"] != expected_total:
        raise RuntimeError(
            "Case count verification failed. "
            f"Expected {expected_total}, "
            f"found {final_health['total_cases']}."
        )

    print("\n=== SAMPLE DATA VERIFICATION ===")

    print(f"Original cases: {original_case_count}")
    print(f"New sample cases: {inserted}")
    print(f"Existing samples skipped: {skipped}")
    print(f"Final cases: {final_health['total_cases']}")

    print("Synthetic dataset SHA256: UNCHANGED")
    print("Storage health: HEALTHY")
    print("Persistence verification: PASSED")

    print("\n=== SAMPLE DATA LOADER COMPLETED ===")

    return {
        "success": True,
        "inserted": inserted,
        "skipped": skipped,
        "total_cases": final_health["total_cases"],
    }


# --------------------------------------------------
# ENTRY POINT
# --------------------------------------------------

if __name__ == "__main__":

    try:
        result = load_sample_data()

        print("\nRESULT:", json.dumps(result, indent=4))

    except Exception as error:

        print("\nSAMPLE DATA LOADER FAILED")
        print(f"Reason: {error}")

        raise
