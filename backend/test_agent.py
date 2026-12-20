
import sys
from pathlib import Path
import json

PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.agent import investigate_alert
from backend.tools import _load_events
from backend.detection import detect_threats


def main():

    print("\n===================================")
    print("   AGENTIC SOC - AGENT TEST")
    print("===================================\n")

    print("[1] Loading security events...")

    records = _load_events()
    print(f"Loaded {len(records)} events.")

    print("\n[2] Finding a real security alert...")

    alerts = detect_threats([
        record["event"] for record in records
    ])

    if not alerts:
        print("No detected alerts found.")
        return

    alert = alerts[0]

    # Recover the original event ID.
    matching_event = None

    for record in records:

        event = record["event"]

        if (
            event.get("username") == alert.get("username")
            and event.get("source_ip") == alert.get("source_ip")
            and event.get("timestamp") == alert.get("timestamp")
        ):
            matching_event = event
            break

    if matching_event is None:
        print("Could not locate original event.")
        return

    alert["event_id"] = matching_event["event_id"]

    print("Original event ID:", alert["event_id"])
    print("Selected alert:")
    print(json.dumps(alert, indent=2, default=str))

    print("\n[3] Starting Gemma investigation...")
    print("Please wait...\n")

    case = investigate_alert(
        alert,
        max_tool_calls=5
    )

    print("\n===================================")
    print("       INVESTIGATION RESULT")
    print("===================================\n")

    print("Case ID:", case["case_id"])
    print("Status:", case["status"])

    print("\nInvestigation Summary:")
    print(case["investigation_summary"])

    print("\nReasoning Summary:")
    print(case["reasoning_summary"])

    print("\nTool Calls:")
    print(json.dumps(
        case["tool_calls"],
        indent=2,
        default=str
    ))

    print("\nEvidence References:")
    print(json.dumps(
        case["evidence_refs"],
        indent=2,
        default=str
    ))

    if case["error"]:
        print("\nInvestigation Error:")
        print(case["error"])

    print("\n===================================")
    print("       AGENT TEST FINISHED")
    print("===================================")


if __name__ == "__main__":
    main()
