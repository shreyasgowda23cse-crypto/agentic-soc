import json
import os
import sqlite3

from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path


# --------------------------------------------------
# STORAGE CONFIGURATION
# --------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parent.parent

DATA_DIRECTORY = PROJECT_ROOT / "data"

DB_FILE = Path(
    os.getenv("SOC_DB_PATH", str(DATA_DIRECTORY / "soc.db"))
)

LEGACY_CASES_FILE = DATA_DIRECTORY / "incidents" / "cases.json"

VALID_VERDICTS = {
    "TRUE_POSITIVE",
    "FALSE_POSITIVE",
    "NEEDS_REVIEW"
}

NOT_FOUND_MESSAGE = "Incident case not found."
CLOSED_MESSAGE = "Incident case is closed and cannot be modified."


# --------------------------------------------------
# TIMESTAMP
# --------------------------------------------------

def _current_timestamp():
    return datetime.now(timezone.utc).isoformat()


# --------------------------------------------------
# DATABASE CONNECTION AND TRANSACTIONS
# --------------------------------------------------

def _connect():
    DB_FILE.parent.mkdir(parents=True, exist_ok=True)

    # isolation_level=None: transactions are controlled explicitly.
    connection = sqlite3.connect(
        DB_FILE,
        timeout=30,
        isolation_level=None
    )
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA foreign_keys=ON")

    return connection


@contextmanager
def _transaction(connection):
    connection.execute("BEGIN IMMEDIATE")

    try:
        yield
        connection.execute("COMMIT")

    except Exception:
        connection.execute("ROLLBACK")
        raise


SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    case_id     TEXT PRIMARY KEY,
    created_at  TEXT NOT NULL,
    status      TEXT,
    case_status TEXT,
    data        TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_cases_created
    ON cases (created_at);

CREATE TABLE IF NOT EXISTS case_history (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id   TEXT NOT NULL REFERENCES cases (case_id),
    action    TEXT NOT NULL,
    analyst   TEXT NOT NULL,
    details   TEXT NOT NULL,
    timestamp TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_history_case
    ON case_history (case_id);
"""


# --------------------------------------------------
# HISTORY HELPERS
# --------------------------------------------------

def _add_history(connection, case_id, action, analyst, details,
                 timestamp=None):
    connection.execute(
        "INSERT INTO case_history "
        "(case_id, action, analyst, details, timestamp) "
        "VALUES (?, ?, ?, ?, ?)",
        (
            case_id,
            action,
            analyst,
            json.dumps(details, default=str),
            timestamp or _current_timestamp()
        )
    )


def _history_for(connection, case_ids):
    history = {case_id: [] for case_id in case_ids}

    if not case_ids:
        return history

    placeholders = ",".join("?" * len(case_ids))

    rows = connection.execute(
        "SELECT case_id, action, analyst, details, timestamp "
        "FROM case_history "
        f"WHERE case_id IN ({placeholders}) "
        "ORDER BY id",
        list(case_ids)
    ).fetchall()

    for row in rows:
        history[row["case_id"]].append({
            "action": row["action"],
            "analyst": row["analyst"],
            "details": json.loads(row["details"]),
            "timestamp": row["timestamp"]
        })

    return history


def _build_case(row, history):
    case = json.loads(row["data"])
    case["activity_log"] = history
    return case


# --------------------------------------------------
# ONE-TIME IMPORT OF THE OLD cases.json
# --------------------------------------------------

def _migrate_legacy_json(connection):
    if not LEGACY_CASES_FILE.exists():
        return

    count = connection.execute(
        "SELECT COUNT(*) FROM cases"
    ).fetchone()[0]

    if count > 0:
        return

    with open(LEGACY_CASES_FILE, "r", encoding="utf-8") as file:
        legacy_cases = json.load(file)

    if not isinstance(legacy_cases, dict):
        return

    with _transaction(connection):
        for case_id, case in legacy_cases.items():
            if not isinstance(case, dict):
                continue

            activity = case.pop("activity_log", [])

            connection.execute(
                "INSERT OR IGNORE INTO cases "
                "(case_id, created_at, status, case_status, data) "
                "VALUES (?, ?, ?, ?, ?)",
                (
                    case_id,
                    case.get("created_at", _current_timestamp()),
                    case.get("status"),
                    case.get("case_status"),
                    json.dumps(case, default=str)
                )
            )

            if not isinstance(activity, list):
                continue

            for entry in activity:
                if not isinstance(entry, dict):
                    continue

                details = entry.get("details", {})
                analyst = "SOC Analyst"

                if isinstance(details, dict):
                    analyst = details.get("analyst", analyst)

                _add_history(
                    connection,
                    case_id,
                    str(entry.get("action", "UNKNOWN")),
                    str(analyst),
                    details,
                    entry.get("timestamp")
                )

    LEGACY_CASES_FILE.rename(
        LEGACY_CASES_FILE.with_name("cases.json.migrated")
    )


# --------------------------------------------------
# INITIALIZE STORAGE
# --------------------------------------------------

def initialize_storage():
    with closing(_connect()) as connection:
        connection.executescript(SCHEMA)
        _migrate_legacy_json(connection)

    return str(DB_FILE)


# --------------------------------------------------
# SAVE INCIDENT CASE
# --------------------------------------------------

def save_incident_case(case):
    if not isinstance(case, dict):
        raise ValueError("Case must be a dictionary.")

    case_id = case.get("case_id")

    if not isinstance(case_id, str) or not case_id.strip():
        raise ValueError("Invalid incident case ID.")

    stored = dict(case)
    stored.pop("activity_log", None)

    # The brief requires a failed model call to produce an
    # "untriaged" case.
    if stored.get("status") == "model_unavailable":
        stored["status"] = "untriaged"

    initialize_storage()

    with closing(_connect()) as connection:
        with _transaction(connection):
            exists = connection.execute(
                "SELECT 1 FROM cases WHERE case_id = ?",
                (case_id,)
            ).fetchone()

            connection.execute(
                "INSERT INTO cases "
                "(case_id, created_at, status, case_status, data) "
                "VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT(case_id) DO UPDATE SET "
                "status = excluded.status, "
                "case_status = excluded.case_status, "
                "data = excluded.data",
                (
                    case_id,
                    stored.get("created_at", _current_timestamp()),
                    stored.get("status"),
                    stored.get("case_status"),
                    json.dumps(stored, default=str)
                )
            )

            if not exists:
                _add_history(
                    connection,
                    case_id,
                    "CASE_CREATED",
                    "system",
                    {"status": stored.get("status")}
                )

        total = connection.execute(
            "SELECT COUNT(*) FROM cases"
        ).fetchone()[0]

    return {
        "success": True,
        "case_id": case_id,
        "total_cases": total,
        "storage_file": str(DB_FILE)
    }


# --------------------------------------------------
# RETRIEVE INCIDENT CASE
# --------------------------------------------------

def get_incident_case(case_id):
    if not isinstance(case_id, str):
        raise ValueError("Case ID must be a string.")

    initialize_storage()

    with closing(_connect()) as connection:
        row = connection.execute(
            "SELECT * FROM cases WHERE case_id = ?",
            (case_id,)
        ).fetchone()

        if row is None:
            return {
                "success": False,
                "message": NOT_FOUND_MESSAGE
            }

        history = _history_for(connection, [case_id])[case_id]

        return {
            "success": True,
            "case": _build_case(row, history)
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

    initialize_storage()

    with closing(_connect()) as connection:
        total = connection.execute(
            "SELECT COUNT(*) FROM cases"
        ).fetchone()[0]

        rows = connection.execute(
            "SELECT * FROM cases ORDER BY created_at DESC LIMIT ?",
            (limit,)
        ).fetchall()

        history = _history_for(
            connection,
            [row["case_id"] for row in rows]
        )

        cases = [
            _build_case(row, history[row["case_id"]])
            for row in rows
        ]

    return {
        "success": True,
        "total_cases": total,
        "returned": len(cases),
        "cases": cases
    }


# --------------------------------------------------
# SHARED READ-MODIFY-WRITE HELPER
# --------------------------------------------------

def _modify_case(case_id, apply_change):
    """
    Loads one case inside a write transaction, refuses closed cases,
    lets apply_change(case) change it and return
    (action, analyst, details, result), then saves the case and
    records the history entry.
    """
    if not isinstance(case_id, str):
        raise ValueError("Case ID must be a string.")

    initialize_storage()

    with closing(_connect()) as connection:
        with _transaction(connection):
            row = connection.execute(
                "SELECT * FROM cases WHERE case_id = ?",
                (case_id,)
            ).fetchone()

            if row is None:
                return {
                    "success": False,
                    "message": NOT_FOUND_MESSAGE
                }

            case = json.loads(row["data"])

            if case.get("case_status") == "closed":
                return {
                    "success": False,
                    "message": CLOSED_MESSAGE
                }

            action, analyst, details, result = apply_change(case)

            connection.execute(
                "UPDATE cases SET status = ?, case_status = ?, "
                "data = ? WHERE case_id = ?",
                (
                    case.get("status"),
                    case.get("case_status"),
                    json.dumps(case, default=str),
                    case_id
                )
            )

            _add_history(connection, case_id, action, analyst, details)

            return result


def _clean_analyst(analyst):
    if not isinstance(analyst, str) or not analyst.strip():
        raise ValueError("Analyst name is required.")

    return analyst.strip()[:100]


def _review(case):
    if not isinstance(case.get("analyst_review"), dict):
        case["analyst_review"] = {}

    return case["analyst_review"]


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

    analyst = _clean_analyst(analyst)

    def apply_change(case):
        review = _review(case)
        previous = review.get("verdict")

        review["verdict"] = verdict
        review["analyst"] = analyst
        review["updated_at"] = _current_timestamp()

        return (
            "VERDICT_UPDATED",
            analyst,
            {
                "verdict": verdict,
                "previous_verdict": previous,
                "analyst": analyst
            },
            {
                "success": True,
                "case_id": case_id,
                "verdict": verdict
            }
        )

    return _modify_case(case_id, apply_change)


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

    if len(override) > 2000 or len(reason) > 2000:
        raise ValueError("Override text exceeds 2000 characters.")

    analyst = _clean_analyst(analyst)

    def apply_change(case):
        _review(case)["ai_override"] = {
            "assessment": override.strip(),
            "reason": reason.strip(),
            "analyst": analyst,
            "timestamp": _current_timestamp()
        }

        return (
            "AI_ASSESSMENT_OVERRIDDEN",
            analyst,
            {
                "assessment": override.strip(),
                "reason": reason.strip(),
                "analyst": analyst
            },
            {
                "success": True,
                "case_id": case_id,
                "override": override.strip()
            }
        )

    return _modify_case(case_id, apply_change)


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

    analyst = _clean_analyst(analyst)

    def apply_change(case):
        review = _review(case)

        if not isinstance(review.get("comments"), list):
            review["comments"] = []

        record = {
            "comment": comment.strip(),
            "analyst": analyst,
            "timestamp": _current_timestamp()
        }

        review["comments"].append(record)

        return (
            "COMMENT_ADDED",
            analyst,
            record,
            {
                "success": True,
                "case_id": case_id,
                "comment": record
            }
        )

    return _modify_case(case_id, apply_change)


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

    analyst = _clean_analyst(analyst)

    def apply_change(case):
        case["case_status"] = "closed"
        case["closed_at"] = _current_timestamp()
        case["closing_reason"] = closing_reason.strip()
        case["closed_by"] = analyst

        return (
            "CASE_CLOSED",
            analyst,
            {
                "closing_reason": closing_reason.strip(),
                "analyst": analyst
            },
            {
                "success": True,
                "case_id": case_id,
                "case_status": "closed",
                "closing_reason": closing_reason.strip()
            }
        )

    # A closed case is refused by _modify_case, so a second close
    # cannot overwrite the first closing reason.
    return _modify_case(case_id, apply_change)


# --------------------------------------------------
# STORAGE HEALTH CHECK
# --------------------------------------------------

def storage_health():
    try:
        initialize_storage()

        with closing(_connect()) as connection:
            total = connection.execute(
                "SELECT COUNT(*) FROM cases"
            ).fetchone()[0]

        return {
            "success": True,
            "storage_available": True,
            "storage_engine": "sqlite",
            "total_cases": total,
            "storage_file": str(DB_FILE)
        }

    except Exception as error:
        return {
            "success": False,
            "storage_available": False,
            "error": str(error)
        }