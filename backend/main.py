import os
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Body, HTTPException, Query, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from backend.ingestion import ingest_events
from backend.detection import detect_threats
from backend.agent import investigate_alert
from backend import case_store
from backend import auth
from backend import health as health_checks



FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"

API_PREFIXES = (
    "/alerts",
    "/cases",
    "/investigate",
    "/login",
    "/logout",
    "/me",
    "/status",
    "/health",
    "/storage",
    "/system",
    "/traces",
)



@asynccontextmanager
async def lifespan(app: FastAPI):
    case_store.initialize_storage()
    auth.init_auth_tables()
    yield


app = FastAPI(
    title="Agentic SOC Triage Console",
    description="AI-powered security monitoring and incident investigation system",
    version="1.7.0",
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
    lifespan=lifespan,

)


def get_allowed_origins():
    origins = [
        "http://127.0.0.1:5500",
        "http://localhost:5500",
    ]

    for origin in os.getenv("CORS_ORIGINS", "").split(","):
        origin = origin.strip()

        if origin and origin != "*" and origin not in origins:
            origins.append(origin)

    return origins



app.add_middleware(
    CORSMiddleware,
    allow_origins=get_allowed_origins(),
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"],
)


@app.middleware("http")
async def cache_control(request, call_next):
    response = await call_next(request)

    if request.url.path.startswith(API_PREFIXES):

        response.headers["Cache-Control"] = "no-store"
    else:
        response.headers["Cache-Control"] = "no-cache"

    return response


def unwrap_result(result):
    if result["success"]:
        return result

    message = result["message"]

    status_code = (
        404
        if message == case_store.NOT_FOUND_MESSAGE

        else 409
    )

    raise HTTPException(status_code=status_code, detail=message)


# ==================================================
# PUBLIC ENDPOINTS
# ==================================================

@app.get("/status")
def status():
    return {
        "message": "Agentic SOC Triage Console is running!",
        "status": "online",
        "version": app.version,

    }


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/storage/health")
def get_storage_health():
    result = case_store.storage_health()

    if not result["success"]:
        raise HTTPException(status_code=503, detail=result)

    return result



# ==================================================
# LOGIN / LOGOUT
# ==================================================

@app.post("/login")
def login(payload: dict = Body(...)):
    result = auth.login(
        payload.get("username"),
        payload.get("password"),
    )

    return {"success": True, **result}



@app.post("/logout")
def logout(
    token: str = Depends(auth.bearer_token),
    analyst: str = Depends(auth.get_current_user),
):
    auth.logout(token)
    return {"success": True}


@app.get("/me")
def me(analyst: str = Depends(auth.get_current_user)):
    return {"username": analyst}


# ==================================================
# SYSTEM HEALTH AND AGENT TRACES (login required)

# ==================================================

@app.get("/system/health")
def system_health(analyst: str = Depends(auth.get_current_user)):
    return health_checks.system_health()


@app.get("/traces")
def list_traces(
    limit: int = Query(default=50, ge=1, le=100),
    analyst: str = Depends(auth.get_current_user),
):
    rows = []

    for case in case_store.list_incident_cases(limit)["cases"]:
        trace = case.get("agent_trace") or {}

        assessment = case.get("ai_assessment") or {}
        alert = case.get("alert") or {}

        rows.append({
            "case_id": case.get("case_id"),
            "created_at": case.get("created_at"),
            "threat": alert.get("threat"),
            "severity": alert.get("severity"),
            "status": case.get("status"),
            "model": case.get("model"),
            "ai_verdict": assessment.get("verdict"),
            "ai_confidence": assessment.get("confidence"),
            "trace_available": bool(trace.get("steps")),
            "totals": trace.get("totals"),
        })


    return {"success": True, "traces": rows}


# ==================================================
# PROTECTED ALERTS AND INVESTIGATION
# ==================================================

@app.get("/alerts")
def get_alerts(analyst: str = Depends(auth.get_current_user)):
    events = ingest_events()
    alerts = detect_threats(events)

    return {
        "total_alerts": len(alerts),
        "alerts": alerts,
    }



# Keep this a plain "def" (not "async def"). The model call blocks,
# and FastAPI runs plain functions in a worker thread.
@app.post("/investigate")
def investigate_security_alert(
    payload: dict = Body(...),
    analyst: str = Depends(auth.get_current_user),
):
    alert = payload.get("alert")

    if not isinstance(alert, dict) or not alert:
        raise HTTPException(
            status_code=400,
            detail="A valid alert object is required.",
        )


    try:
        case = investigate_alert(alert)
        case["investigated_by"] = analyst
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

@app.get("/cases")
def get_incident_cases(
    limit: int = Query(default=50, ge=1, le=100),
    analyst: str = Depends(auth.get_current_user),
):
    return case_store.list_incident_cases(limit)



@app.get("/cases/{case_id}")
def get_incident_by_id(
    case_id: str,
    analyst: str = Depends(auth.get_current_user),
):
    result = case_store.get_incident_case(case_id)

    if not result["success"]:
        raise HTTPException(
            status_code=404,
            detail="Incident case not found.",
        )

    return result



@app.post("/cases/{case_id}/verdict")
def update_case_verdict(
    case_id: str,
    payload: dict = Body(...),
    analyst: str = Depends(auth.get_current_user),
):
    try:
        result = case_store.update_analyst_verdict(
            case_id=case_id,
            verdict=payload.get("verdict"),
            analyst=analyst,
        )

    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))


    return unwrap_result(result)


@app.post("/cases/{case_id}/override")
def override_case_assessment(
    case_id: str,
    payload: dict = Body(...),
    analyst: str = Depends(auth.get_current_user),
):
    try:
        result = case_store.override_ai_assessment(
            case_id=case_id,
            override=payload.get("assessment"),
            reason=payload.get("reason"),
            analyst=analyst,
        )


    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))

    return unwrap_result(result)


@app.post("/cases/{case_id}/comments")
def add_case_comment(
    case_id: str,
    payload: dict = Body(...),
    analyst: str = Depends(auth.get_current_user),
):
    try:
        result = case_store.add_analyst_comment(
            case_id=case_id,

            comment=payload.get("comment"),
            analyst=analyst,
        )

    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))

    return unwrap_result(result)


@app.post("/cases/{case_id}/close")
def close_case(
    case_id: str,
    payload: dict = Body(...),
    analyst: str = Depends(auth.get_current_user),
):

    try:
        result = case_store.close_incident_case(
            case_id=case_id,
            closing_reason=payload.get("closing_reason"),
            analyst=analyst,
        )

    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))

    return unwrap_result(result)


# ==================================================
# FRONTEND (must stay LAST so it never hides an API route)
# ==================================================


if FRONTEND_DIR.is_dir():
    app.mount(
        "/",
        StaticFiles(directory=str(FRONTEND_DIR), html=True),
        name="frontend",
    )