
import os
import secrets

from fastapi import FastAPI, Body, HTTPException, Query, Header, Depends
from fastapi.middleware.cors import CORSMiddleware

from backend.ingestion import ingest_events
from backend.detection import detect_threats
from backend.agent import investigate_alert
from backend import case_store


# ==================================================
# APPLICATION CONFIGURATION
# ==================================================

app = FastAPI(
    title="Agentic SOC Triage Console",
    description="AI-powered security monitoring and incident investigation system",
    version="1.3.0",
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
)


# ==================================================
# API KEY AUTHENTICATION
# ==================================================

def require_api_key(
    x_api_key: str = Header(default="", alias="X-API-Key"),
):
    expected_key = os.getenv("SOC_API_KEY", "").strip()

    if not expected_key:
        raise HTTPException(
            status_code=503,
            detail="Server API key is not configured.",
        )

    if not secrets.compare_digest(x_api_key, expected_key):
        raise HTTPException(
            status_code=401,
            detail="Missing or invalid API key.",
        )


# ==================================================
# CORS CONFIGURATION
# ==================================================

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:5500",
        "http://localhost:5500",
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=[
        "Content-Type",
        "Authorization",
        "X-API-Key",
    ],
)


# ==================================================
# STORAGE INITIALIZATION
# ==================================================

@app.on_event("startup")
def initialize_incident_storage():
    case_store.initialize_storage()


# ==================================================
# PUBLIC HOME ENDPOINT
# ==================================================

@app.get("/")
def home():
    return {
        "message": "Agentic SOC Triage Console is running!",
        "status": "online",
    }


# ==================================================
# PROTECTED ALERT DETECTION
# ==================================================

@app.get(
    "/alerts",
    dependencies=[Depends(require_api_key)],
)
def get_alerts():
    events = ingest_events()
    alerts = detect_threats(events)

    return {
        "total_alerts": len(alerts),
        "alerts": alerts,
    }


# ==================================================
# PROTECTED AI INVESTIGATION
# ==================================================

@app.post(
    "/investigate",
    dependencies=[Depends(require_api_key)],
)
def investigate_security_alert(payload: dict = Body(...)):
    alert = payload.get("alert")

    if not isinstance(alert, dict) or not alert:
        raise HTTPException(
            status_code=400,
            detail="A valid alert object is required.",
        )

    try:
        case = investigate_alert(alert)
        storage_result = case_store.save_incident_case(case)

        return {
            "success": True,
            "message": "Incident investigation processed and saved.",
            "case": case,
            "storage": storage_result,
        }

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=f"Incident processing or storage failed: {str(error)}",
        )


# ==================================================
# PROTECTED CASE MANAGEMENT
# ==================================================

@app.get(
    "/cases",
    dependencies=[Depends(require_api_key)],
)
def get_incident_cases(
    limit: int = Query(default=50, ge=1, le=100),
):
    return case_store.list_incident_cases(limit)


@app.get(
    "/cases/{case_id}",
    dependencies=[Depends(require_api_key)],
)
def get_incident_by_id(case_id: str):
    result = case_store.get_incident_case(case_id)

    if not result["success"]:
        raise HTTPException(
            status_code=404,
            detail="Incident case not found.",
        )

    return result


# ==================================================
# PROTECTED ANALYST VERDICT
# ==================================================

@app.post(
    "/cases/{case_id}/verdict",
    dependencies=[Depends(require_api_key)],
)
def update_case_verdict(case_id: str, payload: dict = Body(...)):
    try:
        result = case_store.update_analyst_verdict(
            case_id=case_id,
            verdict=payload.get("verdict"),
            analyst="SOC Analyst",
        )

        if not result["success"]:
            raise HTTPException(status_code=404, detail=result["message"])

        return result

    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))


# ==================================================
# PROTECTED AI ASSESSMENT OVERRIDE
# ==================================================

@app.post(
    "/cases/{case_id}/override",
    dependencies=[Depends(require_api_key)],
)
def override_case_assessment(case_id: str, payload: dict = Body(...)):
    try:
        result = case_store.override_ai_assessment(
            case_id=case_id,
            override=payload.get("assessment"),
            reason=payload.get("reason"),
            analyst="SOC Analyst",
        )

        if not result["success"]:
            raise HTTPException(status_code=404, detail=result["message"])

        return result

    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))


# ==================================================
# PROTECTED ANALYST COMMENTS
# ==================================================

@app.post(
    "/cases/{case_id}/comments",
    dependencies=[Depends(require_api_key)],
)
def add_case_comment(case_id: str, payload: dict = Body(...)):
    try:
        result = case_store.add_analyst_comment(
            case_id=case_id,
            comment=payload.get("comment"),
            analyst="SOC Analyst",
        )

        if not result["success"]:
            raise HTTPException(status_code=404, detail=result["message"])

        return result

    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))


# ==================================================
# PROTECTED CASE CLOSURE
# ==================================================

@app.post(
    "/cases/{case_id}/close",
    dependencies=[Depends(require_api_key)],
)
def close_case(case_id: str, payload: dict = Body(...)):
    try:
        result = case_store.close_incident_case(
            case_id=case_id,
            closing_reason=payload.get("closing_reason"),
            analyst="SOC Analyst",
        )

        if not result["success"]:
            status_code = (
                404
                if result["message"] == "Incident case not found."
                else 409
            )

            raise HTTPException(
                status_code=status_code,
                detail=result["message"],
            )

        return result

    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))


# ==================================================
# PUBLIC STORAGE HEALTH
# ==================================================

@app.get("/storage/health")
def get_storage_health():
    health = case_store.storage_health()

    if not health["success"]:
        raise HTTPException(status_code=503, detail=health)

    return health
