<div align="center">

# Agentic SOC Triage Console

### Rules detect. A local model investigates. A human decides.

![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-003B57?logo=sqlite&logoColor=white)
![Ollama](https://img.shields.io/badge/Ollama-Gemma_3_4B-222222)

[Results](#results-at-a-glance) · [How it works](#how-it-works) · [Quick start](#quick-start) · [Limits](#known-limits)

<img src="docs/images/Dashboard.png" alt="Dashboard showing 16 alerts: 7 critical and 9 high" width="100%">

</div>

A SOC triage tool for a small office. It raises alerts from Windows and Linux security events, investigates them with read-only tools and keeps every log on your own machine.

## Results at a glance

Measured on synthetic data: 20,000 events with 11 planted incidents (8 real, 3 benign decoys).

| Measure | Result |
|---|---|
| Real incidents detected by the rules | 8 of 8 |
| Decoys that also raised alerts | 3 of 3 |
| Total alerts | 16 |
| Agent verdicts matching ground truth | 3 of 6 incidents run |
| Sent to a human (`NEEDS_REVIEW`) | 2 of 6 |
| Model failed (`untriaged`) | 1 of 6 |
| Time per investigation on CPU | about 2 minutes |

The agent has not been run on the other 5 incidents, and none of this predicts performance on real logs. See [docs/accuracy.md](docs/accuracy.md) for each case.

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

### Design decisions

- **Rules detect, the model investigates.** Detection is repeatable and testable, and does not depend on the model.
- **The analyst decides.** The agent only proposes. Overrides and closures are recorded with username and time.
- **Read-only tools.** The agent can look up evidence but cannot change systems.
- **Failures stay visible.** If the model fails or times out, the case is saved as `untriaged` with its evidence.
- **Evidence you can check.** Conclusions cite the file, line and event ID.

## Detection rules

| ID | Fires when | Severity |
|---|---|---|
| AUTH-001 | 5 or more failed logins from one IP, gaps of 10 minutes or less | High |
| AUTH-002 | Successful login from that IP within 30 minutes of the burst | Critical |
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

A Docker setup (`.\setup.ps1`) is included but has not been tested on a clean machine.

## Configuration

<details>
<summary>Show configuration</summary>

All settings are optional. Copy `.env.example` to `.env`, then add `--env-file .env` to the run command.

| Variable | Default | Purpose |
|---|---|---|
| `OLLAMA_MODEL` | `gemma3:4b` | Triage model |
| `OLLAMA_URL` | `http://localhost:11434/api/chat` | Ollama endpoint |
| `MAX_TOOL_CALLS` | `2` | Extra lookups the model may request |
| `OLLAMA_REQUEST_TIMEOUT` | `180` | Seconds per model call |
| `INVESTIGATION_BUDGET_SECONDS` | `300` | Total seconds per investigation |
| `SESSION_HOURS` | `8` | Login session length |
| `SOC_DB_PATH` | `data/soc.db` | Database location |
| `SOC_EVENTS_FILE` | `data/synthetic/events.jsonl` | Evidence source file |

</details>

## API

<details>
<summary>Show api</summary>

Interactive docs are at http://127.0.0.1:8000/docs. All API routes except `/health`, `/status`, `/storage/health` and `/login` need a bearer token.

| Endpoint | Purpose |
|---|---|
| `POST /login`, `POST /logout`, `GET /me` | Session |
| `GET /alerts` | Alerts from the rules |
| `POST /investigate` | Run the agent on an alert |
| `GET /cases`, `GET /cases/{id}` | Cases and history |
| `POST /cases/{id}/verdict`, `/override`, `/comments`, `/close` | Analyst actions |
| `GET /traces`, `GET /system/health` | Agent runs and health |

</details>

## Testing

```powershell
pip install -r requirements-dev.txt
python -m pytest -q
```

## Troubleshooting

<details>
<summary>Show troubleshooting</summary>

| Problem | Fix |
|---|---|
| Cases show `untriaged` | Check that Ollama is running and `ollama list` shows the model |
| Investigation is slow | Use a GPU or a smaller model |
| Page shows BACKEND OFFLINE | Clear site data for 127.0.0.1:8000 and reload |
| Locked out | Wait 5 minutes or restart the server |
| Forgot password | Run `python -m backend.create_user <name>` again |

</details>

## Known limits

- Reads JSONL only; no raw syslog or EVTX parsers
- Rules are written in Python, not Sigma
- Brute-force detection groups by source IP only
- No analyst assignment
- Tested only on synthetic data

## Project layout

```text
backend/    API, detection, agent, tools, storage, auth, health
frontend/   Web console
data/       Sample events, ground truth, known-bad IPs
docs/       Accuracy report
tests/      API regression script
```
