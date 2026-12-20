
import logging

from fastapi import FastAPI, Body, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware

from backend.ingestion import ingest_events
from backend.detection import detect_threats
from backend.agent import investigate_alert
from backend import case_store


logger = logging.getLogger(__name__)


# --------------------------------------------------
# APPLICATION CONFIGURATION
# --------------------------------------------------

app = FastAPI(
    title="Agentic SOC Triage Console",
    description="AI-powered security monitoring and incident investigation system",
    version="1.2.0"
)


# --------------------------------------------------
# CORS CONFIGURATION
# --------------------------------------------------

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:5500",
        "http://localhost:5500"
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"],
)


# --------------------------------------------------
# INITIALIZE INCIDENT STORAGE
# --------------------------------------------------

@app.on_event("startup")
def initialize_incident_storage():
    case_store.initialize_storage()


# --------------------------------------------------
# HOME API
# --------------------------------------------------

@app.get("/")
def home():
    return {
        "message": "Agentic SOC Triage Console is running!",
        "status": "online"
    }


# --------------------------------------------------
# ALERT DETECTION API
# --------------------------------------------------

@app.get("/alerts")
def get_alerts():
    events = ingest_events()
    alerts = detect_threats(events)

    return {
        "total_alerts": len(alerts),
        "alerts": alerts
    }


# --------------------------------------------------
# AI INCIDENT INVESTIGATION API
# --------------------------------------------------

@app.post("/investigate")
def investigate_security_alert(payload: dict = Body(...)):
    alert = payload.get("alert")

    if not isinstance(alert, dict) or not alert:
        raise HTTPException(
            status_code=400,
            detail="A valid alert object is required."
        )

    try:
        case = investigate_alert(alert)
        storage_result = case_store.save_incident_case(case)

        return {
            "success": True,
            "message": "Incident investigation processed and saved.",
            "case": case,
            "storage": storage_result
        }

    except Exception:
        logger.exception("Incident investigation or storage failed")

        raise HTTPException(
            status_code=500,
            detail="Incident processing or storage failed."
        )


# --------------------------------------------------
# LIST SAVED INCIDENT CASES
# --------------------------------------------------

@app.get("/cases")
def get_incident_cases(
    limit: int = Query(default=50, ge=1, le=100)
):
    return case_store.list_incident_cases(limit)


# --------------------------------------------------
# RETRIEVE INCIDENT BY CASE ID
# --------------------------------------------------

@app.get("/cases/{case_id}")
def get_incident_by_id(case_id: str):
    result = case_store.get_incident_case(case_id)

    if not result["success"]:
        raise HTTPException(
            status_code=404,
            detail="Incident case not found."
        )

    return result


# --------------------------------------------------
# UPDATE ANALYST VERDICT
# --------------------------------------------------

@app.post("/cases/{case_id}/verdict")
def update_case_verdict(
    case_id: str,
    payload: dict = Body(...)
):
    verdict = payload.get("verdict")
    analyst = payload.get("analyst", "SOC Analyst")

    try:
        result = case_store.update_analyst_verdict(
            case_id=case_id,
            verdict=verdict,
            analyst=analyst
        )

        if not result["success"]:
            raise HTTPException(
                status_code=404,
                detail=result["message"]
            )

        return result

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )


# --------------------------------------------------
# OVERRIDE AI ASSESSMENT
# --------------------------------------------------

@app.post("/cases/{case_id}/override")
def override_case_assessment(
    case_id: str,
    payload: dict = Body(...)
):
    override = payload.get("assessment")
    reason = payload.get("reason")
    analyst = payload.get("analyst", "SOC Analyst")

    try:
        result = case_store.override_ai_assessment(
            case_id=case_id,
            override=override,
            reason=reason,
            analyst=analyst
        )

        if not result["success"]:
            raise HTTPException(
                status_code=404,
                detail=result["message"]
            )

        return result

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )


# --------------------------------------------------
# ADD ANALYST COMMENT
# --------------------------------------------------

@app.post("/cases/{case_id}/comments")
def add_case_comment(
    case_id: str,
    payload: dict = Body(...)
):
    comment = payload.get("comment")
    analyst = payload.get("analyst", "SOC Analyst")

    try:
        result = case_store.add_analyst_comment(
            case_id=case_id,
            comment=comment,
            analyst=analyst
        )

        if not result["success"]:
            raise HTTPException(
                status_code=404,
                detail=result["message"]
            )

        return result

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )


# --------------------------------------------------
# CLOSE INCIDENT CASE
# --------------------------------------------------

@app.post("/cases/{case_id}/close")
def close_case(
    case_id: str,
    payload: dict = Body(...)
):
    closing_reason = payload.get("closing_reason")
    analyst = payload.get("analyst", "SOC Analyst")

    try:
        result = case_store.close_incident_case(
            case_id=case_id,
            closing_reason=closing_reason,
            analyst=analyst
        )

        if not result["success"]:
            raise HTTPException(
                status_code=404 if result["message"] == "Incident case not found."
                else 409,
                detail=result["message"]
            )

        return result

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )


# --------------------------------------------------
# INCIDENT STORAGE HEALTH
# --------------------------------------------------

@app.get("/storage/health")
def get_storage_health():
    health = case_store.storage_health()

    if not health["success"]:
        raise HTTPException(
            status_code=503,
            detail=health
        )

    return health
