<div align="center">

# Agentic SOC Triage Console

### Rules detect. A local model investigates. A human decides.

![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-003B57?logo=sqlite&logoColor=white)
![Ollama](https://img.shields.io/badge/Ollama-Gemma_3_4B-222222)

[How it works](#how-it-works) · [Features](#features) · [Quick start](#quick-start) · [API](#api)

<img src="docs/Dashboard.png" alt="Dashboard showing 16 alerts: 7 critical and 9 high" width="100%">

</div>

A local-first SOC triage tool for a small office. It raises alerts from Windows and Linux security events, investigates them with read-only tools and keeps every log on your own machine.

## Highlights

- **Private by design:** the AI model runs locally through Ollama
- **Human in control:** the agent proposes and the analyst decides
- **Traceable evidence:** conclusions cite the file, line and event ID
- **Full audit trail:** analyst actions and agent runs are recorded
- **Sample data included:** 20,000 synthetic events with planted attack scenarios ([evaluation report](docs/accuracy.md))

## How it works

```mermaid
flowchart LR
    A[Security events<br>JSONL] --> B[Detection rules]
    B --> C[Alerts]
    C --> D[Triage agent<br>Gemma 3 4B]
    D <--> E[Read-only tools]
    D --> F[Verdict, confidence,<br>cited log lines]
    F --> G[Analyst decision]
    G --> H[(SQLite case history)]
```

## Detection rules

| ID | Detects | Severity |
|---|---|---|
| AUTH-001 | Brute force: 5+ failed logins from one IP in a burst | High |
| AUTH-002 | Successful login within 30 minutes of a brute-force burst | Critical |
| PRIV-001 | New admin account or privilege command | Critical |
| PS-001 | Encoded, hidden or download PowerShell | High |

## Features

- Case workflow: verdict, AI override with reason, comments, close and lock
- Agent traces: prompts, tool calls, results, token counts and duration
- System health page for model, ingestion and storage status
- Downloadable daily client report
- Analyst login with PBKDF2 password hashing, session tokens and lockout

## Quick start

You need Python 3.12+, [Ollama](https://ollama.com/download) and a modern browser.

```powershell
git clone https://github.com/shreyasgowda23cse-crypto/agentic-soc
cd agentic-soc
ollama pull gemma3:4b
python -m venv venv
.\venv\Scripts\Activate.ps1        # Linux: source venv/bin/activate
pip install -r requirements.txt
python -m backend.create_user analyst   # password: 10+ characters
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000, sign in, pick an alert and click **Investigate**. For the daily report, choose **2026-12-13**, the date of the sample events.

## Configuration

All settings are optional. Copy `.env.example` to `.env`, then add `--env-file .env` to the run command.

| Variable | Default | Purpose |
|---|---|---|
| `OLLAMA_MODEL` | `gemma3:4b` | Triage model |
| `OLLAMA_URL` | `http://localhost:11434/api/chat` | Ollama endpoint |
| `MAX_TOOL_CALLS` | `2` | Extra lookups the model may request |
| `SESSION_HOURS` | `8` | Login session length |
| `SOC_DB_PATH` | `data/soc.db` | Database location |

## API

Interactive docs are at http://127.0.0.1:8000/docs. Protected routes use a bearer token from `POST /login`.

| Endpoint | Purpose |
|---|---|
| `GET /alerts` | Alerts from the rules |
| `POST /investigate` | Run the agent on an alert |
| `GET /cases`, `GET /cases/{id}` | Cases and history |
| `POST /cases/{id}/verdict`, `/override`, `/comments`, `/close` | Analyst actions |
| `GET /traces`, `GET /system/health` | Agent runs and health |

## Testing

```powershell
pip install -r requirements-dev.txt
python -m pytest -q
```

## Project layout

```text
backend/    API, detection, agent, tools, storage, auth, health
frontend/   Web console
data/       Sample events, ground truth, known-bad IPs
docs/       Screenshot and evaluation report
tests/      API regression script
```
