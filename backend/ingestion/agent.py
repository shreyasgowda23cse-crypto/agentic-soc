import json
import os
import socket
import time
import urllib.error
import urllib.request
import uuid

from datetime import datetime, timezone

from backend.tools import execute_tool, TOOL_FUNCTIONS


# ==================================================
# AGENT CONFIGURATION
# ==================================================

OLLAMA_URL = os.getenv(
    "OLLAMA_URL",
    "http://localhost:11434/api/chat"
)

DEFAULT_MODEL = os.getenv("OLLAMA_MODEL", "gemma3:4b")

MAX_TOOL_CALLS = int(os.getenv("MAX_TOOL_CALLS", "3"))

# Per model call timeout (seconds). CPU inference is slow.
REQUEST_TIMEOUT = int(os.getenv("OLLAMA_REQUEST_TIMEOUT", "180"))

# Total time allowed for one whole investigation (seconds).
INVESTIGATION_BUDGET_SECONDS = int(
    os.getenv("INVESTIGATION_BUDGET_SECONDS", "300")
)

# Extra time allowed only for the final summary call.
FINALIZE_GRACE_SECONDS = 90

# Ollama generation limits
NUM_CTX = int(os.getenv("OLLAMA_NUM_CTX", "4096"))
NUM_PREDICT = int(os.getenv("OLLAMA_NUM_PREDICT", "450"))
KEEP_ALIVE = os.getenv("OLLAMA_KEEP_ALIVE", "30m")

# Prompt size limits (characters)
MAX_ALERT_CHARS = 3000
MAX_TOOL_RESULT_CHARS = 2500
MAX_RESPONSE_LENGTH = 12000


# ==================================================
# TIMESTAMP HELPER
# ==================================================

def get_utc_timestamp():
    return datetime.now(timezone.utc).isoformat()


# ==================================================
# INCIDENT CASE CREATION
# ==================================================

def create_incident_case(alert):
    return {
        "case_id": str(uuid.uuid4()),
        "created_at": get_utc_timestamp(),
        "status": "pending",
        "alert": alert,
        "model": DEFAULT_MODEL,
        "investigation_summary": "",
        "reasoning_summary": "",
        "tool_calls": [],
        "tool_results": [],
        "evidence_refs": [],
        "error": None
    }


# ==================================================
# ALERT NORMALIZATION
# ==================================================

def prepare_alert(alert):
    if not isinstance(alert, dict):
        raise ValueError("Alert must be a dictionary.")

    # Compact JSON (no indent) = fewer tokens for the model.
    return json.dumps(
        alert,
        separators=(",", ":"),
        default=str
    )[:MAX_ALERT_CHARS]


def compact_result(result):
    return json.dumps(
        result,
        separators=(",", ":"),
        default=str
    )[:MAX_TOOL_RESULT_CHARS]


# ==================================================
# GEMMA MODEL CONNECTION
# ==================================================

def query_gemma(messages, model=DEFAULT_MODEL, timeout=None):
    payload = {
        "model": model,
        "messages": messages,
        "stream": False,
        "format": "json",
        "keep_alive": KEEP_ALIVE,
        "options": {
            "temperature": 0.1,
            "num_ctx": NUM_CTX,
            "num_predict": NUM_PREDICT
        }
    }

    request = urllib.request.Request(
        OLLAMA_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    try:
        with urllib.request.urlopen(
            request,
            timeout=timeout or REQUEST_TIMEOUT
        ) as response:
            response_data = json.loads(
                response.read().decode("utf-8")
            )

    except urllib.error.HTTPError as error:
        details = error.read().decode("utf-8", errors="replace")
        raise RuntimeError(
            f"Ollama HTTP {error.code}: {details[:2000]}"
        ) from error

    except (socket.timeout, TimeoutError) as error:
        raise RuntimeError(
            "Ollama request timed out. The model is too slow for "
            "this prompt on the current hardware."
        ) from error

    except urllib.error.URLError as error:
        raise RuntimeError(
            f"Cannot connect to Ollama: {error.reason}"
        ) from error

    content = response_data.get(
        "message", {}
    ).get("content", "")

    if not content:
        raise ValueError("Gemma returned an empty response.")

    return content


def call_model_with_budget(messages, model, hard_deadline):
    remaining = hard_deadline - time.monotonic()

    if remaining < 15:
        raise TimeoutError("Investigation time budget exhausted.")

    return query_gemma(
        messages,
        model=model,
        timeout=min(REQUEST_TIMEOUT, remaining)
    )


# ==================================================
# STRUCTURED JSON RESPONSE PARSER
# ==================================================

def parse_agent_response(content):
    if not isinstance(content, str):
        raise ValueError("Model response must be text.")

    try:
        result = json.loads(content)

    except json.JSONDecodeError:
        start = content.find("{")
        end = content.rfind("}")

        if start == -1 or end <= start:
            raise ValueError("Invalid model JSON response.")

        result = json.loads(content[start:end + 1])

    if not isinstance(result, dict):
        raise ValueError("Agent response must be a JSON object.")

    return result


# ==================================================
# APPROVED TOOL DEFINITIONS
# ==================================================

def get_tool_descriptions():
    return {
        "get_alert_details": {
            "description": (
                "Retrieve a detected alert using its actual event ID."
            ),
            "arguments": {
                "event_id": "integer"
            }
        },
        "search_user_events": {
            "description": (
                "Search security events associated with a username."
            ),
            "arguments": {
                "username": "string",
                "limit": "integer (optional)"
            }
        },
        "search_ip_events": {
            "description": (
                "Search security events associated with a source IP."
            ),
            "arguments": {
                "source_ip": "string",
                "limit": "integer (optional)"
            }
        },
        "get_event_evidence": {
            "description": (
                "Retrieve original event evidence using an actual "
                "event ID returned by a search."
            ),
            "arguments": {
                "event_id": "integer"
            }
        }
    }


# ==================================================
# EVIDENCE EXTRACTION
# ==================================================

def collect_evidence(case, result):
    if not isinstance(result, dict):
        return

    evidence = result.get("evidence")

    if isinstance(evidence, dict):
        case["evidence_refs"].append(evidence)

    events = result.get("events", [])

    if isinstance(events, list):
        for item in events:
            if not isinstance(item, dict):
                continue

            event_evidence = item.get("evidence")

            if isinstance(event_evidence, dict):
                case["evidence_refs"].append(event_evidence)

    unique_evidence = []
    seen = set()

    for reference in case["evidence_refs"]:
        key = (
            reference.get("file"),
            reference.get("line"),
            str(reference.get("event_id"))
        )

        if key not in seen:
            seen.add(key)
            unique_evidence.append(reference)

    case["evidence_refs"] = unique_evidence


# ==================================================
# EXTRACT ACTUAL EVENT IDS FROM SEARCH RESULTS
# ==================================================

def get_searched_event_ids(case):
    event_ids = set()

    for record in case["tool_results"]:
        if record.get("tool_name") not in (
            "search_user_events",
            "search_ip_events"
        ):
            continue

        result = record.get("result", {})

        if not isinstance(result, dict):
            continue

        if result.get("success") is not True:
            continue

        events = result.get("events", [])

        if not isinstance(events, list):
            continue

        for item in events:
            if not isinstance(item, dict):
                continue

            event = item.get("event", {})

            if not isinstance(event, dict):
                continue

            event_id = event.get("event_id")

            if (
                isinstance(event_id, int)
                and not isinstance(event_id, bool)
            ):
                event_ids.add(event_id)

    return event_ids


# ==================================================
# TOOL ARGUMENT VALIDATION
# ==================================================

def validate_tool_arguments(
    tool_name,
    arguments,
    alert,
    case
):
    if tool_name not in TOOL_FUNCTIONS:
        raise ValueError("Unapproved investigation tool.")

    if not isinstance(arguments, dict):
        raise ValueError("Tool arguments must be an object.")

    if not isinstance(alert, dict):
        raise ValueError("Alert context is required for validation.")

    schemas = {
        "get_alert_details": {"event_id"},
        "search_user_events": {"username", "limit"},
        "search_ip_events": {"source_ip", "limit"},
        "get_event_evidence": {"event_id"}
    }

    required = {
        "get_alert_details": {"event_id"},
        "search_user_events": {"username"},
        "search_ip_events": {"source_ip"},
        "get_event_evidence": {"event_id"}
    }

    if tool_name not in schemas:
        raise ValueError("Tool has no validation schema.")

    if set(arguments) - schemas[tool_name]:
        raise ValueError("Unexpected tool arguments.")

    if not required[tool_name].issubset(arguments):
        raise ValueError("Required tool arguments are missing.")

    if tool_name in (
        "get_alert_details",
        "get_event_evidence"
    ):
        event_id = arguments.get("event_id")

        if (
            not isinstance(event_id, int)
            or isinstance(event_id, bool)
        ):
            raise ValueError("event_id must be an integer.")

        if event_id < 0:
            raise ValueError("Invalid event_id.")

        if tool_name == "get_alert_details":
            alert_event_id = alert.get("event_id")

            if (
                not isinstance(alert_event_id, int)
                or isinstance(alert_event_id, bool)
                or alert_event_id != event_id
            ):
                raise ValueError(
                    "Event ID must come directly from the incoming alert."
                )

        if tool_name == "get_event_evidence":
            if event_id not in get_searched_event_ids(case):
                raise ValueError(
                    "Evidence retrieval requires an event ID "
                    "returned by a successful search."
                )

    if tool_name == "search_user_events":
        username = arguments.get("username")

        if (
            not isinstance(username, str)
            or not username.strip()
        ):
            raise ValueError("A valid username is required.")

        supplied_username = alert.get("username")

        if (
            not isinstance(supplied_username, str)
            or username.casefold() != supplied_username.casefold()
        ):
            raise ValueError(
                "Username must match the incoming alert."
            )

    if tool_name == "search_ip_events":
        source_ip = arguments.get("source_ip")

        if (
            not isinstance(source_ip, str)
            or not source_ip.strip()
        ):
            raise ValueError("A valid source IP is required.")

        supplied_ip = alert.get("source_ip")

        if (
            not isinstance(supplied_ip, str)
            or source_ip != supplied_ip
        ):
            raise ValueError(
                "Source IP must match the incoming alert."
            )

    if "limit" in arguments:
        limit = arguments["limit"]

        if (
            not isinstance(limit, int)
            or isinstance(limit, bool)
            or not 1 <= limit <= 100
        ):
            raise ValueError(
                "Limit must be between 1 and 100."
            )

    return arguments


# ==================================================
# SAFE TOOL EXECUTION
# ==================================================

def run_investigation_tool(
    tool_name,
    arguments,
    alert,
    case
):
    validate_tool_arguments(
        tool_name,
        arguments,
        alert,
        case
    )

    result = execute_tool(
        tool_name,
        arguments
    )

    if not isinstance(result, dict):
        return {
            "success": False,
            "error": "Invalid tool response."
        }

    return result


# ==================================================
# TIMESTAMPED TOOL EXECUTION
# ==================================================

def execute_investigation_tool_with_trace(
    case,
    tool_name,
    arguments,
    alert=None
):
    tool_started_at = get_utc_timestamp()
    start_clock = datetime.now(timezone.utc)

    try:
        result = run_investigation_tool(
            tool_name,
            arguments,
            alert,
            case
        )

    except Exception as error:
        result = {
            "success": False,
            "error": str(error)
        }

    end_clock = datetime.now(timezone.utc)

    tool_completed_at = end_clock.isoformat()

    duration_ms = round(
        (end_clock - start_clock).total_seconds() * 1000,
        2
    )

    success = result.get("success") is True

    case["tool_calls"].append({
        "tool_name": tool_name,
        "arguments": arguments,
        "success": success,
        "timestamp": tool_started_at,
        "started_at": tool_started_at,
        "completed_at": tool_completed_at,
        "duration_ms": duration_ms
    })

    case["tool_results"].append({
        "tool_name": tool_name,
        "result": result,
        "timestamp": tool_started_at,
        "started_at": tool_started_at,
        "completed_at": tool_completed_at,
        "duration_ms": duration_ms
    })

    collect_evidence(case, result)

    return result


# ==================================================
# FALLBACK INVESTIGATION SUMMARY
# ==================================================

def fallback_summary(alert):
    if not isinstance(alert, dict):
        return "Alert received. Manual investigation required."

    threat = alert.get(
        "threat",
        alert.get("event_type", "Unknown threat")
    )

    severity = alert.get("severity", "Unknown")
    username = alert.get("username", "Unknown")
    source_ip = alert.get("source_ip", "Unknown")

    return (
        "Automated AI investigation could not be completed. "
        f"Incoming alert severity: {severity}. "
        f"Reported threat: {threat}. "
        f"Username: {username}. "
        f"Source IP: {source_ip}. "
        "No unverified findings should be treated as confirmed. "
        "Manual investigation may be required."
    )


# ==================================================
# BUILD EVIDENCE-BASED FALLBACK REPORT
# ==================================================

def build_evidence_summary(case, alert):
    if not isinstance(alert, dict):
        alert = {}

    events_found = []
    seen_ids = set()

    for record in case.get("tool_results", []):
        result = record.get("result", {})

        if (
            not isinstance(result, dict)
            or result.get("success") is not True
        ):
            continue

        candidates = []

        direct_event = result.get("event")

        if isinstance(direct_event, dict):
            candidates.append(direct_event)

        if "event_id" in result:
            candidates.append(result)

        events = result.get("events", [])

        if isinstance(events, list):
            for item in events:
                if not isinstance(item, dict):
                    continue

                nested_event = item.get("event")

                if isinstance(nested_event, dict):
                    candidates.append(nested_event)

                elif "event_id" in item:
                    candidates.append(item)

        for event in candidates:
            event_id = event.get("event_id")

            key = (
                str(event_id)
                if event_id is not None
                else json.dumps(event, sort_keys=True, default=str)
            )

            if key in seen_ids:
                continue

            seen_ids.add(key)
            events_found.append(event)

    successful_tools = sum(
        1
        for call in case.get("tool_calls", [])
        if call.get("success") is True
    )

    lines = [
        "Evidence-based investigation report.",
        "",
        (
            "Reported threat: "
            f"{alert.get('threat', alert.get('event_type', 'Unknown'))}."
        ),
        f"Alert severity: {alert.get('severity', 'Unknown')}.",
        f"Username: {alert.get('username', 'Unknown')}.",
        f"Source IP: {alert.get('source_ip', 'Unknown')}.",
        "",
        f"Successful tool executions: {successful_tools}.",
        (
            "Evidence references collected: "
            f"{len(case.get('evidence_refs', []))}."
        ),
        f"Event records examined: {len(events_found)}."
    ]

    for event in events_found[:10]:
        lines.extend([
            "",
            f"Event ID: {event.get('event_id', 'Unavailable')}",
            f"Event type: {event.get('event_type', 'Unavailable')}",
            f"Username: {event.get('username', 'Unavailable')}",
            f"Source IP: {event.get('source_ip', 'Unavailable')}",
            f"Timestamp: {event.get('timestamp', 'Unavailable')}",
            f"Suspicious flag: {event.get('suspicious', 'Unavailable')}"
        ])

    lines.extend([
        "",
        "Assessment limitation:",
        (
            "This report summarizes collected records. A suspicious "
            "flag or matching event alone does not establish malicious "
            "activity. Analyst verification is required before assigning "
            "a final security verdict."
        )
    ])

    return "\n".join(lines)


# ==================================================
# FINALIZATION
# ==================================================

def finalize_investigation(messages, case, model, hard_deadline):
    try:
        final_messages = messages + [{
            "role": "user",
            "content": (
                "Do not execute any more tools. "
                "Review the actual investigation results and original evidence. "
                "Separate observed facts from possible threats. "
                "Do not invent findings or reveal private chain-of-thought. "
                "Keep summary under 120 words and reasoning_summary "
                "under 60 words. "
                "Return only a JSON object with these fields: "
                '{"action":"final","summary":"...","reasoning_summary":"..."}'
            )
        }]

        raw_response = call_model_with_budget(
            final_messages,
            model,
            hard_deadline
        )

        decision = parse_agent_response(raw_response)

        if decision.get("action") != "final":
            raise ValueError(
                "Model did not return a final investigation response."
            )

        summary = decision.get("summary", "")
        reasoning = decision.get("reasoning_summary", "")

        if (
            not isinstance(summary, str)
            or not summary.strip()
        ):
            raise ValueError(
                "Model returned an empty investigation summary."
            )

        if not isinstance(reasoning, str):
            reasoning = ""

        if not case.get("evidence_refs"):
            raise ValueError(
                "No original event evidence was collected."
            )

        case["investigation_summary"] = summary[:4000]
        case["reasoning_summary"] = reasoning[:2000]
        case["status"] = "completed"
        case["error"] = None

        return case

    except Exception as error:
        # Preserve the investigation even if final AI generation fails.
        case["investigation_summary"] = build_evidence_summary(
            case,
            case.get("alert", {})
        )

        case["reasoning_summary"] = (
            "The approved investigation tools executed and their results "
            "were preserved. The final AI-generated assessment could not "
            "be completed. This report summarizes collected evidence only. "
            "An analyst must verify the findings."
        )

        case["status"] = "partial"
        case["error"] = (
            f"AI finalization issue: {str(error)}"
        )

        return case


# ==================================================
# SYSTEM PROMPT
# ==================================================

SYSTEM_PROMPT = """
You are a cybersecurity SOC investigation agent.

Use only the supplied approved, read-only tools.

Return exactly one JSON object per response.

TOOL REQUEST FORMAT:
{
    "action": "tool_call",
    "tool_name": "search_user_events",
    "arguments": {
        "username": "john",
        "limit": 10
    }
}

FINAL RESPONSE FORMAT:
{
    "action": "final",
    "summary": "Concise investigation findings.",
    "reasoning_summary": "Concise evidence-based explanation."
}

INVESTIGATION RULES:

1. Never invent event IDs or investigation results.
2. The incoming alert may not contain an event_id.
3. If the alert has no event_id, never guess one.
4. Search using the supplied username and source IP.
5. Compare event timestamp, username, source IP and threat.
6. Use actual event IDs returned by search results for evidence retrieval.
7. Never assume every matching event is suspicious.
8. Separate confirmed facts from potential threats.
9. Use only the supplied approved tool names.
10. Never execute generated Python or shell commands.
11. Never request destructive or write operations.
12. If a tool fails, consider another available tool.
13. Do not repeat identical tool calls.
14. Finish when sufficient evidence is available or further investigation is not useful.
15. Never reveal private internal chain-of-thought.
16. Keep summary under 120 words and reasoning_summary under 60 words.
17. Use at most 3 tool calls in total, then give the final response.

A search result is not automatically proof of malicious activity.
Use original event evidence to support conclusions.
If evidence is unavailable, explicitly state the limitation.
"""


# ==================================================
# MAIN AGENT LOOP
# ==================================================

def investigate_alert(
    alert,
    model=DEFAULT_MODEL,
    max_tool_calls=MAX_TOOL_CALLS
):
    case = create_incident_case(alert)
    case["model"] = model

    try:
        if not isinstance(alert, dict):
            raise ValueError("Alert must be a dictionary.")

        max_tool_calls = int(max_tool_calls)

        if not 0 <= max_tool_calls <= 10:
            raise ValueError(
                "max_tool_calls must be between 0 and 10."
            )

        alert_json = prepare_alert(alert)

    except (ValueError, TypeError) as error:
        case["status"] = "failed"
        case["error"] = str(error)
        case["investigation_summary"] = fallback_summary(alert)
        return case

    messages = [
        {
            "role": "system",
            "content": SYSTEM_PROMPT
        },
        {
            "role": "user",
            "content": (
                "Investigate this security alert:\n"
                + alert_json
                + "\n\nApproved tools:\n"
                + json.dumps(
                    get_tool_descriptions(),
                    separators=(",", ":")
                )
                + "\n\nStart your investigation."
            )
        }
    ]

    started = time.monotonic()
    soft_deadline = started + INVESTIGATION_BUDGET_SECONDS
    hard_deadline = soft_deadline + FINALIZE_GRACE_SECONDS

    seen_calls = set()
    repeated_attempts = 0
    bad_responses = 0

    # Protects against endless loops (bad tools, bad actions, repeats).
    max_iterations = max_tool_calls * 2 + 4
    iterations = 0

    try:
        if max_tool_calls == 0:
            return finalize_investigation(
                messages,
                case,
                model,
                hard_deadline
            )

        while (
            len(case["tool_calls"]) < max_tool_calls
            and iterations < max_iterations
        ):
            iterations += 1

            # Out of time: stop calling tools, go to finalization.
            if time.monotonic() >= soft_deadline:
                break

            raw_response = call_model_with_budget(
                messages,
                model,
                soft_deadline
            )

            decision = parse_agent_response(raw_response)
            action = decision.get("action")

            # ------------------------------------------
            # FINAL RESPONSE
            # ------------------------------------------

            if action == "final":
                summary = decision.get("summary", "")
                reasoning = decision.get("reasoning_summary", "")

                if (
                    not isinstance(summary, str)
                    or not summary.strip()
                ):
                    raise ValueError(
                        "Agent returned an empty summary."
                    )

                if not isinstance(reasoning, str):
                    reasoning = ""

                if not case["evidence_refs"]:
                    case["status"] = "partial"
                    case["investigation_summary"] = (
                        summary[:4000]
                        + "\n\nEvidence limitation: no original event "
                        "evidence was collected. Findings remain unverified."
                    )
                    case["reasoning_summary"] = reasoning[:2000]

                    return case

                case["investigation_summary"] = summary[:4000]
                case["reasoning_summary"] = reasoning[:2000]
                case["status"] = "completed"
                case["error"] = None

                return case

            # ------------------------------------------
            # TOOL REQUEST
            # ------------------------------------------

            if action == "tool_call":
                tool_name = decision.get("tool_name")
                arguments = decision.get("arguments", {})

                if not isinstance(tool_name, str):
                    raise ValueError("Invalid tool name.")

                if tool_name not in TOOL_FUNCTIONS:
                    bad_responses += 1

                    messages.append({
                        "role": "assistant",
                        "content": raw_response
                    })
                    messages.append({
                        "role": "user",
                        "content": (
                            f"The tool '{tool_name}' is not approved. "
                            "Do not call it again. Use only these approved tools: "
                            + ", ".join(sorted(TOOL_FUNCTIONS.keys()))
                            + ". Select the most relevant approved tool and continue."
                        )
                    })

                    if bad_responses >= 3:
                        break

                    continue

                if not isinstance(arguments, dict):
                    raise ValueError("Invalid tool arguments.")

                call_signature = json.dumps(
                    [tool_name, arguments],
                    sort_keys=True,
                    default=str
                )

                if call_signature in seen_calls:
                    repeated_attempts += 1

                    messages.append({
                        "role": "assistant",
                        "content": raw_response
                    })

                    messages.append({
                        "role": "user",
                        "content": (
                            "This identical tool request was already "
                            "attempted. Do not repeat it. Use another "
                            "approved tool if useful, or provide your "
                            "final evidence-based summary."
                        )
                    })

                    if repeated_attempts >= 2:
                        break

                    continue

                seen_calls.add(call_signature)

                result = execute_investigation_tool_with_trace(
                    case,
                    tool_name,
                    arguments,
                    alert
                )

                messages.append({
                    "role": "assistant",
                    "content": raw_response
                })

                messages.append({
                    "role": "user",
                    "content": (
                        "Investigation tool result:\n"
                        + compact_result(result)
                        + "\n\nContinue investigating or return the final "
                        "JSON summary. Use only real event IDs from "
                        "searches. Do not repeat identical calls."
                    )
                })

                continue

            # Unknown action: tell the model once, then stop.
            bad_responses += 1

            messages.append({
                "role": "assistant",
                "content": raw_response
            })
            messages.append({
                "role": "user",
                "content": (
                    "Invalid action. Return a JSON object with action "
                    "'tool_call' or 'final'."
                )
            })

            if bad_responses >= 3:
                break

        # ----------------------------------------------
        # FINALIZATION AFTER TOOL LIMIT, REPEATS OR TIME
        # ----------------------------------------------

        return finalize_investigation(
            messages,
            case,
            model,
            hard_deadline
        )

    except Exception as error:
        case["status"] = (
            "partial"
            if case["tool_calls"]
            else "model_unavailable"
        )

        case["error"] = str(error)

        if case["tool_calls"] and case["evidence_refs"]:
            case["investigation_summary"] = build_evidence_summary(
                case,
                alert
            )

            case["reasoning_summary"] = (
                "Investigation tools collected evidence, but the AI "
                "investigation loop encountered an error. The displayed "
                "report is based on collected records, not a completed "
                "AI assessment. Analyst verification is required."
            )

        elif not case["investigation_summary"]:
            case["investigation_summary"] = fallback_summary(alert)

            case["reasoning_summary"] = (
                "The AI investigation could not be completed. "
                "Manual investigation may be required."
            )

        return case