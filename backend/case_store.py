
import json
import os
import tempfile

from pathlib import Path
from threading import RLock
from datetime import datetime, timezone


# --------------------------------------------------
# STORAGE CONFIGURATION
# --------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parent.parent

INCIDENT_DIRECTORY = PROJECT_ROOT / "data" / "incidents"

CASES_FILE = INCIDENT_DIRECTORY / "cases.json"

_STORAGE_LOCK = RLock()

VALID_VERDICTS = {
    "TRUE_POSITIVE",
    "FALSE_POSITIVE",
    "NEEDS_REVIEW"
}


# --------------------------------------------------
# TIMESTAMP
# --------------------------------------------------

def _current_timestamp():

    return datetime.now(timezone.utc).isoformat()


# --------------------------------------------------
# INITIALIZE STORAGE
# --------------------------------------------------

def initialize_storage():

    with _STORAGE_LOCK:

        INCIDENT_DIRECTORY.mkdir(
            parents=True,
            exist_ok=True
        )

        if not CASES_FILE.exists():
            _write_cases({})

    return str(CASES_FILE)


# --------------------------------------------------
# READ INCIDENT DATABASE
# --------------------------------------------------

def _read_cases():

    INCIDENT_DIRECTORY.mkdir(
        parents=True,
        exist_ok=True
    )

    if not CASES_FILE.exists():
        return {}

    try:

        with open(
            CASES_FILE,
            "r",
            encoding="utf-8"
        ) as file:

            cases = json.load(file)

        if not isinstance(cases, dict):
            raise ValueError(
                "Incident database must contain a JSON object."
            )

        return cases

    except json.JSONDecodeError as error:

        raise RuntimeError(
            "Incident database is corrupted. "
            "Original data has been preserved."
        ) from error


# --------------------------------------------------
# WRITE INCIDENT DATABASE
# --------------------------------------------------

def _write_cases(cases):

    INCIDENT_DIRECTORY.mkdir(
        parents=True,
        exist_ok=True
    )

    temporary_path = None

    try:

        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=INCIDENT_DIRECTORY,
            suffix=".tmp",
            delete=False
        ) as temporary_file:

            temporary_path = Path(temporary_file.name)

            json.dump(
                cases,
                temporary_file,
                indent=4,
                ensure_ascii=False
            )

            temporary_file.flush()
            os.fsync(temporary_file.fileno())

        os.replace(
            temporary_path,
            CASES_FILE
        )

    finally:

        if (
            temporary_path is not None
            and temporary_path.exists()
        ):

            temporary_path.unlink()


# --------------------------------------------------
# SAVE INCIDENT CASE
# --------------------------------------------------

def save_incident_case(case):

    if not isinstance(case, dict):
        raise ValueError("Case must be a dictionary.")

    case_id = case.get("case_id")

    if not isinstance(case_id, str) or not case_id.strip():
        raise ValueError("Invalid incident case ID.")

    with _STORAGE_LOCK:

        cases = _read_cases()

        cases[case_id] = case

        _write_cases(cases)

    return {
        "success": True,
        "case_id": case_id,
        "total_cases": len(cases),
        "storage_file": str(CASES_FILE)
    }


# --------------------------------------------------
# RETRIEVE INCIDENT CASE
# --------------------------------------------------

def get_incident_case(case_id):

    if not isinstance(case_id, str):
        raise ValueError("Case ID must be a string.")

    with _STORAGE_LOCK:

        cases = _read_cases()

        case = cases.get(case_id)

        if case is None:

            return {
                "success": False,
                "message": "Incident case not found."
            }

        return {
            "success": True,
            "case": case
        }


# --------------------------------------------------
# LIST INCIDENT CASES
# --------------------------------------------------

def list_incident_cases(limit=50):

    try:
        limit = int(limit)
    except (ValueError, TypeError):
        raise ValueError("Limit must be an integer.")

    limit = max(1, min(limit, 100))

    with _STORAGE_LOCK:

        cases = _read_cases()

        all_cases = list(cases.values())

        all_cases.sort(
            key=lambda case: case.get("created_at", ""),
            reverse=True
        )

        return {
            "success": True,
            "total_cases": len(all_cases),
            "returned": min(len(all_cases), limit),
            "cases": all_cases[:limit]
        }


# --------------------------------------------------
# RECORD ANALYST ACTIVITY
# --------------------------------------------------

def _record_activity(case, action, details):

    if not isinstance(case.get("activity_log"), list):
        case["activity_log"] = []

    case["activity_log"].append({

        "action": action,

        "details": details,

        "timestamp": _current_timestamp()

    })


# --------------------------------------------------
# ANALYST VERDICT
# --------------------------------------------------

def update_analyst_verdict(
    case_id,
    verdict,
    analyst="SOC Analyst"
):

    verdict = str(verdict).upper().strip()

    if verdict not in VALID_VERDICTS:
        raise ValueError(
            "Invalid verdict. Use TRUE_POSITIVE, "
            "FALSE_POSITIVE or NEEDS_REVIEW."
        )

    with _STORAGE_LOCK:

        cases = _read_cases()

        case = cases.get(case_id)

        if case is None:
            return {
                "success": False,
                "message": "Incident case not found."
            }

        if not isinstance(case.get("analyst_review"), dict):
            case["analyst_review"] = {}

        case["analyst_review"]["verdict"] = verdict

        case["analyst_review"]["analyst"] = analyst

        case["analyst_review"]["updated_at"] = (
            _current_timestamp()
        )

        _record_activity(
            case,
            "VERDICT_UPDATED",
            {
                "verdict": verdict,
                "analyst": analyst
            }
        )

        _write_cases(cases)

    return {
        "success": True,
        "case_id": case_id,
        "verdict": verdict
    }


# --------------------------------------------------
# AI ASSESSMENT OVERRIDE
# --------------------------------------------------

def override_ai_assessment(
    case_id,
    override,
    reason,
    analyst="SOC Analyst"
):

    if not isinstance(override, str) or not override.strip():
        raise ValueError("Override assessment is required.")

    if not isinstance(reason, str) or not reason.strip():
        raise ValueError("Override reason is required.")

    with _STORAGE_LOCK:

        cases = _read_cases()

        case = cases.get(case_id)

        if case is None:
            return {
                "success": False,
                "message": "Incident case not found."
            }

        if not isinstance(case.get("analyst_review"), dict):
            case["analyst_review"] = {}

        case["analyst_review"]["ai_override"] = {
            "assessment": override.strip(),
            "reason": reason.strip(),
            "analyst": analyst,
            "timestamp": _current_timestamp()
        }

        _record_activity(
            case,
            "AI_ASSESSMENT_OVERRIDDEN",
            {
                "assessment": override.strip(),
                "reason": reason.strip(),
                "analyst": analyst
            }
        )

        _write_cases(cases)

    return {
        "success": True,
        "case_id": case_id,
        "override": override.strip()
    }


# --------------------------------------------------
# ADD ANALYST COMMENT
# --------------------------------------------------

def add_analyst_comment(
    case_id,
    comment,
    analyst="SOC Analyst"
):

    if not isinstance(comment, str) or not comment.strip():
        raise ValueError("Comment cannot be empty.")

    if len(comment) > 5000:
        raise ValueError("Comment exceeds 5000 characters.")

    with _STORAGE_LOCK:

        cases = _read_cases()

        case = cases.get(case_id)

        if case is None:
            return {
                "success": False,
                "message": "Incident case not found."
            }

        if not isinstance(case.get("analyst_review"), dict):
            case["analyst_review"] = {}

        if not isinstance(case["analyst_review"].get("comments"), list):
            case["analyst_review"]["comments"] = []

        comment_record = {
            "comment": comment.strip(),
            "analyst": analyst,
            "timestamp": _current_timestamp()
        }

        case["analyst_review"]["comments"].append(
            comment_record
        )

        _record_activity(
            case,
            "COMMENT_ADDED",
            comment_record
        )

        _write_cases(cases)

    return {
        "success": True,
        "case_id": case_id,
        "comment": comment_record
    }


# --------------------------------------------------
# CLOSE INCIDENT CASE
# --------------------------------------------------

def close_incident_case(
    case_id,
    closing_reason,
    analyst="SOC Analyst"
):

    if (
        not isinstance(closing_reason, str)
        or not closing_reason.strip()
    ):
        raise ValueError("A closing reason is required.")

    if len(closing_reason) > 2000:
        raise ValueError("Closing reason exceeds 2000 characters.")

    with _STORAGE_LOCK:

        cases = _read_cases()

        case = cases.get(case_id)

        if case is None:
            return {
                "success": False,
                "message": "Incident case not found."
            }

        if case.get("case_status") == "closed":
            return {
                "success": False,
                "message": "Incident case is already closed."
            }

        case["case_status"] = "closed"

        case["closed_at"] = _current_timestamp()

        case["closing_reason"] = closing_reason.strip()

        case["closed_by"] = analyst

        _record_activity(
            case,
            "CASE_CLOSED",
            {
                "closing_reason": closing_reason.strip(),
                "analyst": analyst
            }
        )

        _write_cases(cases)

    return {
        "success": True,
        "case_id": case_id,
        "case_status": "closed",
        "closing_reason": closing_reason.strip()
    }


# --------------------------------------------------
# STORAGE HEALTH CHECK
# --------------------------------------------------

def storage_health():

    try:

        initialize_storage()

        cases = _read_cases()

        return {
            "success": True,
            "storage_available": True,
            "total_cases": len(cases),
            "storage_file": str(CASES_FILE)
        }

    except Exception as error:

        return {
            "success": False,
            "storage_available": False,
            "error": str(error)
        }
