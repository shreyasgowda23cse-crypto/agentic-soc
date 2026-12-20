import json
import time
import urllib.error
import urllib.request

from collections import Counter
from contextlib import closing
from datetime import datetime, timezone

from backend import agent, case_store, tools
from backend.detection import detect_threats
from backend.ingestion import ingest_events


def _get_json(url, timeout=5):
    with urllib.request.urlopen(url, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def model_health():
    base = agent.OLLAMA_URL.split("/api/")[0]
    model = agent.DEFAULT_MODEL

    result = {
        "ollama_url": base,
        "model": model,
        "reachable": False,
        "model_installed": False,
        "model_loaded": False,
        "running_on": "not loaded",
        "error": None
    }


    try:
        tags = _get_json(base + "/api/tags")
        names = [m.get("name", "") for m in tags.get("models", [])]
        result["reachable"] = True
        result["model_installed"] = model in names

        for loaded in _get_json(base + "/api/ps").get("models", []):
            if loaded.get("name") == model:
                result["model_loaded"] = True
                result["running_on"] = (
                    "GPU" if loaded.get("size_vram", 0) > 0 else "CPU"
                )

    except (urllib.error.URLError, OSError, ValueError) as error:
        result["error"] = f"Cannot reach Ollama: {error}"

    return result


def ingestion_health():
    result = {"events_file_found": False, "error": None}

    try:
        result.update(tools.event_stats())
        result["events_file_found"] = True

        clock = time.monotonic()
        alerts = detect_threats(ingest_events())
        result["detection_seconds"] = round(time.monotonic() - clock, 2)
        result["alerts_raised"] = len(alerts)
        result["alerts_by_severity"] = dict(

            Counter(alert.get("severity") for alert in alerts)
        )

    except Exception as error:
        result["error"] = str(error)

    return result


def case_health():
    result = {"total": 0, "by_status": {}, "analysts": 0, "error": None}

    try:
        with closing(case_store._connect()) as connection:
            rows = connection.execute(
                "SELECT COALESCE(status, 'unknown') AS status, COUNT(*) AS n "
                "FROM cases GROUP BY status"
            ).fetchall()

            result["by_status"] = {row["status"]: row["n"] for row in rows}
            result["total"] = sum(result["by_status"].values())

            result["analysts"] = connection.execute(
                "SELECT COUNT(*) FROM users WHERE disabled = 0"
            ).fetchone()[0]

    except Exception as error:
        result["error"] = str(error)

    return result



def system_health():
    model = model_health()
    ingestion = ingestion_health()
    storage = case_store.storage_health()
    cases = case_health()

    healthy = (
        model["reachable"]
        and model["model_installed"]
        and ingestion["events_file_found"]
        and not ingestion["error"]
        and storage.get("success") is True
    )

    return {
        "status": "ok" if healthy else "degraded",
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "model": model,
        "ingestion": ingestion,
        "storage": storage,
        "cases": cases
    }