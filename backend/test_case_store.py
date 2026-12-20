
import sys
import tempfile
import uuid
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend import case_store


def main():
    original_directory = case_store.INCIDENT_DIRECTORY
    original_file = case_store.CASES_FILE

    try:
        # Use temporary storage so real incident data stays untouched.
        with tempfile.TemporaryDirectory() as temporary_directory:
            temporary_path = Path(temporary_directory)

            case_store.INCIDENT_DIRECTORY = temporary_path / "incidents"
            case_store.CASES_FILE = case_store.INCIDENT_DIRECTORY / "cases.json"

            print("\n[1] Initializing incident storage...")
            print(case_store.initialize_storage())

            test_case = {
                "case_id": str(uuid.uuid4()),
                "created_at": "2026-12-15T10:00:00",
                "status": "completed",
                "alert": {
                    "severity": "CRITICAL",
                    "threat": "Privilege Escalation",
                    "username": "test_user"
                },
                "investigation_summary": "Storage verification test.",
                "tool_calls": [],
                "evidence_refs": []
            }

            print("\n[2] Saving incident case...")
            saved = case_store.save_incident_case(test_case)
            print(saved)

            print("\n[3] Retrieving incident case...")
            retrieved = case_store.get_incident_case(test_case["case_id"])
            print(retrieved)

            print("\n[4] Listing incident cases...")
            listed = case_store.list_incident_cases()
            print("Total cases:", listed["total_cases"])

            print("\n[5] Checking storage health...")
            health = case_store.storage_health()
            print(health)

            # Verify all operations.
            assert saved["success"] is True
            assert retrieved["success"] is True
            assert retrieved["case"]["case_id"] == test_case["case_id"]
            assert listed["total_cases"] == 1
            assert health["storage_available"] is True

            print("\nSUCCESS: All storage tests passed!")

    finally:
        case_store.INCIDENT_DIRECTORY = original_directory
        case_store.CASES_FILE = original_file


if __name__ == "__main__":
    main()
