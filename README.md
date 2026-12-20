@'
# Agentic SOC Triage Console

An installable SOC triage tool for a small office. It ingests Windows and Linux security events, raises alerts with detection rules, and lets a local open-weights model (Gemma 3 4B through Ollama) investigate each alert with read-only tools. Analysts review the results in a web console. No log data leaves the machine.

The agent proposes and the analyst decides: every verdict, override, comment and closure is recorded with the analyst's username and a timestamp.

## 1. Features

- **Detection rules** (`backend/detection.py`): brute-force bursts (5+ failed logins in one burst), successful login after brute force, new admin account or privilege commands, and suspicious PowerShell (encoded, hidden or download commands).
- **Triage agent** (`backend/agent.py`): runs four lookups automatically (alert event, log search around the alert, IP reputation from a local list, past cases), may request up to 2 more, then returns a verdict, a confidence value and cited log lines.
- **Read-only tools** (`backend/tools.py`): alert details, user search, IP search, event evidence, search around alert, process tree, IP reputation, past-case lookup.
- **Evidence links**: every conclusion cites `file line N (event ID)` from `data/synthetic/events.jsonl`.
- **Untriaged fallback**: if the model fails or times out, the case is still created with status `untriaged` and an evidence report.
- **Case workflow**: verdict, AI override with reason, comments, close with reason. Closed cases are locked.
- **Agent traces**: every run stores prompts, tool calls, results, token counts and duration.
- **System Health page**: model status (reachable, installed, CPU or GPU), ingestion status, storage and case counts.
- **Daily client report**: generated in the browser and downloadable as text.
- **Analyst login**: PBKDF2 password hashing, session tokens, lockout after 5 failed attempts.
- **Local-only**: the server binds to 127.0.0.1 by default and storage is SQLite (`data/soc.db`).

## 2. Architecture

```text
events.jsonl (Windows/Linux events)
        |
        v
 Ingestion --> Detection rules --> Alerts
                                     |
                                     v
                  Agent (Gemma 3 4B via Ollama)
                  |  automatic lookups + up to 2 requested lookups
                  v
        Verdict + confidence + cited log lines
                  |
                  v
   SQLite: cases, case_history, users, sessions
                  |
                  v
 Web console: alerts, cases, traces, health, reports
```

## 3. Requirements

- Windows 10/11 (PowerShell) or Linux
- Python 3.12 or later
- Ollama (https://ollama.com/download) with the `gemma3:4b` model
- A browser (Chrome, Edge or Firefox)

## 4. Install

```powershell
# 1. Pull the model (Ollama must be running)
ollama pull gemma3:4b

# 2. Create the environment and install dependencies
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt

# 3. Create the first analyst account (you will be asked for a password, minimum 10 characters)
python -m backend.create_user analyst
```

The sample data is included (`data/synthetic/events.jsonl`). To regenerate it, run `python data\synthetic\generate_events.py`.

### Docker alternative (untested)

`.\setup.ps1` builds the app, starts an Ollama container, pulls the model and creates an analyst. These files have **not been tested on a clean machine**. Use the manual install above if they fail.

## 5. Configure

All settings are optional environment variables. Copy `.env.example` to `.env` to change them.

| Variable | Default | Purpose |
|---|---|---|
| `OLLAMA_MODEL` | `gemma3:4b` | Model used for triage |
| `OLLAMA_URL` | `http://localhost:11434/api/chat` | Ollama endpoint |
| `MAX_TOOL_CALLS` | `2` | Extra lookups the model may request |
| `OLLAMA_REQUEST_TIMEOUT` | `180` | Seconds per model call |
| `INVESTIGATION_BUDGET_SECONDS` | `300` | Total time for one investigation |
| `SESSION_HOURS` | `8` | Login session length |
| `SOC_DB_PATH` | `data/soc.db` | SQLite database location |
| `SOC_EVENTS_FILE` | `data/synthetic/events.jsonl` | Event file used for evidence lines |

There are no API keys or secrets in the code. Never commit `.env`.

## 6. Run and use

```powershell
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

(Add `--env-file .env` if you created a `.env` file.)

1. Open http://127.0.0.1:8000 and sign in.
2. Open an alert from the queue and click **Investigate**. On CPU, one investigation takes about 1 to 3 minutes.
3. Read the AI summary, verdict, confidence and the cited log lines in the case view.
4. Save a verdict, override the AI (with a reason), add comments, then close the case with a reason.
5. Open **Traces & Health** to inspect every agent run and the model and ingestion status.
6. Open **Reports**, choose a date and click **Generate Daily Report**. The sample events are dated **2026-12-13**, so use that date to see alerts in the report.

Add more analysts with `python -m backend.create_user <name>`. Running it again for an existing name resets that analyst's password.

## 7. Testing

```powershell
pip install -r requirements-dev.txt
python -m pytest -q
```

The tests cover the detection rules, including the brute-force burst threshold, the success-after-brute-force rule, and command-based PowerShell and privilege detection.

## 8. Sample data and accuracy

The generator plants 11 incidents in 20,000 events: 8 real incidents and 3 decoys that look suspicious but are benign. The ground truth is in `data/synthetic/planted_incidents.json`.

The rules raise 16 alerts: all 8 real incidents are detected, and the 3 decoys also fire because the rules cannot judge intent. The agent was run on 6 of the 11 incidents: 3 matched the ground truth, 2 returned `NEEDS_REVIEW` instead of a firm verdict, and 1 was saved as `untriaged` after a model timeout. Details and explanations are in `docs/accuracy.md`.

## 9. API

All routes except `/health`, `/status`, `/storage/health` and `/login` require `Authorization: Bearer <token>` from `POST /login`. Interactive documentation is at http://127.0.0.1:8000/docs.

| Endpoint | Purpose |
|---|---|
| `POST /login`, `POST /logout`, `GET /me` | Analyst session |
| `GET /alerts` | Alerts raised by the rules |
| `POST /investigate` | Run the agent on an alert |
| `GET /cases`, `GET /cases/{id}` | Cases with trace and history |
| `POST /cases/{id}/verdict`, `/override`, `/comments`, `/close` | Analyst actions |
| `GET /traces` | Agent run summaries |
| `GET /system/health` | Model, ingestion, storage and case health |

## 10. Troubleshooting

| Problem | Fix |
|---|---|
| Port 8000 already in use | `$p = (Get-NetTCPConnection -LocalPort 8000 -State Listen).OwningProcess; Stop-Process -Id $p -Force` |
| Page shows BACKEND OFFLINE | Clear site data for 127.0.0.1:8000 and press Ctrl+Shift+R, or use a private window |
| Investigation is slow | The model runs on CPU. Set `OLLAMA_MODEL` to a smaller model, or use a GPU |
| Cases show `untriaged` | Ollama is stopped, the model is missing, or the call timed out. Check **Traces & Health**, then run `ollama list` |
| Locked out after failed logins | Wait 5 minutes or restart the server |
| Forgot a password | Run `python -m backend.create_user <name>` to reset it |

## 11. Uninstall

Stop the server and delete the project folder. For Docker, run `docker compose down -v`. Remove the model with `ollama rm gemma3:4b` if you no longer need it.

## 12. Known limits

- Docker files were not tested on a clean machine.
- No Sigma-style YAML rules. The rules are Python code in `backend/detection.py`.
- Events are read from a JSONL file. There are no raw Linux auth/syslog or Windows EVTX parsers yet.
- The accuracy sample is 6 of 11 incidents, because the model runs on CPU.
- The sample data is synthetic, so the results do not show how the system performs on real client logs.
- Brute-force detection groups failures by source IP.
- Analyst assignment is not implemented.
- The daily report is built in the browser from the alerts and cases the API returns.

## 13. Project layout

```text
backend/     API, detection rules, agent, tools, storage, auth, health
frontend/    Web console (index.html, ops.html, script.js, style.css)
data/        synthetic events, planted-incident ground truth, threat_intel/known_bad_ips.txt
docs/        accuracy.md
tests/       tests
```

See `CHANGELOG.md` for version history.
'@ | Set-Content README.md -Encoding utf8
code README.md
