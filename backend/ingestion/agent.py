
import json
import uuid
import os
import urllib.request

from datetime import datetime, timezone

from backend.tools import execute_tool, TOOL_FUNCTIONS


# --------------------------------------------------
# AGENT CONFIGURATION
# --------------------------------------------------

OLLAMA_URL = os.getenv(
    "OLLAMA_URL",
    "http://localhost:11434/api/chat"
)

DEFAULT_MODEL = "gemma3:4b"

MAX_TOOL_CALLS = 6

REQUEST_TIMEOUT = 120

MAX_RESPONSE_LENGTH = 12000


# --------------------------------------------------
# TIMESTAMP HELPER
# --------------------------------------------------

def get_utc_timestamp():

    return datetime.now(timezone.utc).isoformat()


# --------------------------------------------------
# INCIDENT CASE CREATION
# --------------------------------------------------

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


# --------------------------------------------------
# ALERT NORMALIZATION
# --------------------------------------------------

def prepare_alert(alert):

    if not isinstance(alert, dict):
        raise ValueError("Alert must be a dictionary.")

    return json.dumps(
        alert,
        indent=2,
        default=str
    )[:MAX_RESPONSE_LENGTH]


# --------------------------------------------------
# GEMMA MODEL CONNECTION
# --------------------------------------------------

def query_gemma(messages, model=DEFAULT_MODEL):

    payload = {
        "model": model,
        "messages": messages,
        "stream": False,
        "format": "json",
        "options": {
            "temperature": 0.1
        }
    }

    request = urllib.request.Request(
        OLLAMA_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json"
        },
        method="POST"
    )

    with urllib.request.urlopen(
        request,
        timeout=REQUEST_TIMEOUT
    ) as response:

        response_data = json.loads(
            response.read().decode("utf-8")
        )

    content = response_data.get(
        "message", {}
    ).get("content", "")

    if not content:
        raise ValueError("Gemma returned an empty response.")

    return content


# --------------------------------------------------
# STRUCTURED JSON RESPONSE PARSER
# --------------------------------------------------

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


# --------------------------------------------------
# TOOL DEFINITIONS
# --------------------------------------------------

def get_tool_descriptions():

    return {
        "get_alert_details": {
            "description": "Retrieve details of an alert using its actual event ID.",
            "arguments": {
                "event_id": "integer"
            }
        },

        "search_user_events": {
            "description": "Search security events associated with a username.",
            "arguments": {
                "username": "string",
                "limit": "integer (optional)"
            }
        },

        "search_ip_events": {
            "description": "Search security events associated with a source IP.",
            "arguments": {
                "source_ip": "string",
                "limit": "integer (optional)"
            }
        },

        "get_event_evidence": {
            "description": "Retrieve original security event evidence using its actual event ID.",
            "arguments": {
                "event_id": "integer"
            }
        }
    }


# --------------------------------------------------
# EVIDENCE EXTRACTION
# --------------------------------------------------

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


# --------------------------------------------------
# SAFE TOOL EXECUTION
# --------------------------------------------------

def run_investigation_tool(tool_name, arguments, alert=None):

    if tool_name not in TOOL_FUNCTIONS:

        return {
            "success": False,
            "error": "Tool is not permitted."
        }

    if not isinstance(arguments, dict):

        return {
            "success": False,
            "error": "Tool arguments must be an object."
        }

    # Never invent an event ID.

    if tool_name in (
        "get_alert_details",
        "get_event_evidence"
    ):

        event_id = arguments.get("event_id")

        if not isinstance(event_id, int) or isinstance(event_id, bool):

            return {
                "success": False,
                "error": "A valid integer event_id is required."
            }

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


# --------------------------------------------------
# TIMESTAMPED TOOL EXECUTION
# --------------------------------------------------

def execute_investigation_tool_with_trace(
    case,
    tool_name,
    arguments,
    alert=None
):

    # Capture the actual tool execution start time.

    tool_started_at = get_utc_timestamp()

    start_clock = datetime.now(timezone.utc)

    try:

        result = run_investigation_tool(
            tool_name,
            arguments,
            alert
        )

    except Exception as error:

        # Preserve failed tool executions in the trace.

        result = {
            "success": False,
            "error": str(error)
        }

    # Capture the actual tool completion time.

    end_clock = datetime.now(timezone.utc)

    tool_completed_at = end_clock.isoformat()

    duration_ms = round(
        (end_clock - start_clock).total_seconds() * 1000,
        2
    )

    success = result.get("success", False)

    # Complete execution trace.

    tool_record = {
        "tool_name": tool_name,
        "arguments": arguments,
        "success": success,
        "timestamp": tool_started_at,
        "started_at": tool_started_at,
        "completed_at": tool_completed_at,
        "duration_ms": duration_ms
    }

    case["tool_calls"].append(tool_record)

    # Preserve the corresponding tool result.

    case["tool_results"].append({
        "tool_name": tool_name,
        "result": result,
        "timestamp": tool_started_at,
        "started_at": tool_started_at,
        "completed_at": tool_completed_at,
        "duration_ms": duration_ms
    })

    # Collect evidence returned by the tool.

    collect_evidence(
        case,
        result
    )

    return result


# --------------------------------------------------
# FALLBACK INVESTIGATION
# --------------------------------------------------

def fallback_summary(alert):

    if not isinstance(alert, dict):
        return "Alert received. Manual investigation required."

    threat = alert.get(
        "threat",
        alert.get("event_type", "Unknown threat")
    )

    severity = alert.get(
        "severity",
        "Unknown"
    )

    username = alert.get(
        "username",
        "Unknown"
    )

    source_ip = alert.get(
        "source_ip",
        "Unknown"
    )

    return (
        f"Automated AI investigation unavailable. "
        f"Alert classified as {severity} severity. "
        f"Detected threat: {threat}. "
        f"Associated username: {username}. "
        f"Source IP: {source_ip}. "
        f"Manual investigation is required."
    )


# --------------------------------------------------
# INVESTIGATION FINALIZATION
# --------------------------------------------------

def finalize_investigation(messages, case, model):

    messages.append({
        "role": "user",
        "content": (
            "The investigation tool-call budget has been reached. "
            "Do not request or execute any more tools. "
            "Review all previously returned evidence and produce "
            "your final JSON response now. "
            "Clearly state any uncertainty. "
            "Use this format: "
            '{"action":"final","summary":"...","reasoning_summary":"..."}'
        )
    })

    raw_response = query_gemma(
        messages,
        model=model
    )

    decision = parse_agent_response(raw_response)

    if decision.get("action") != "final":
        raise ValueError(
            "Agent did not produce a final investigation response."
        )

    summary = decision.get("summary", "")

    reasoning = decision.get(
        "reasoning_summary",
        ""
    )

    if not isinstance(summary, str) or not summary.strip():
        raise ValueError("Final investigation summary is empty.")

    if not isinstance(reasoning, str):
        reasoning = ""

    case["investigation_summary"] = summary[:4000]

    case["reasoning_summary"] = reasoning[:2000]

    case["status"] = "completed"

    return case


# --------------------------------------------------
# MAIN AGENT LOOP
# --------------------------------------------------

def investigate_alert(
    alert,
    model=DEFAULT_MODEL,
    max_tool_calls=MAX_TOOL_CALLS
):

    case = create_incident_case(alert)

    case["model"] = model

    # Validate configuration.

    try:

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

    # System instructions.

    system_prompt = """
You are a cybersecurity SOC investigation agent.

Investigate security alerts using only approved,
read-only investigation tools.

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
    "summary": "Investigation findings.",
    "reasoning_summary": "Evidence supporting the findings."
}

INVESTIGATION RULES:

1. Never invent event IDs or investigation results.

2. The incoming alert may not contain an event_id.

3. If the alert has no event_id, do not call
   get_alert_details using a guessed ID.

4. Search using the supplied username and source IP.

5. Identify events matching the alert's timestamp,
   username, source IP and threat.

6. Use the actual event_id returned by search results
   when requesting get_event_evidence.

7. Never assume every matching event is suspicious.

8. Use the returned evidence to distinguish
   confirmed facts from potential threats.

9. Use only the supplied approved tool names.

10. Never execute generated Python or shell commands.

11. Do not request destructive or write operations.

12. If a tool fails, consider another available tool.

13. Do not repeatedly call the same tool with
    identical arguments.

14. Provide a final summary when sufficient evidence
    is available or when further investigation is not useful.

15. Do not reveal private internal chain-of-thought.
    Provide only a concise evidence-based explanation.
"""

    messages = [
        {
            "role": "system",
            "content": system_prompt
        },
        {
            "role": "user",
            "content": (
                "Investigate this security alert:\n"
                + alert_json
                + "\n\nApproved tools:\n"
                + json.dumps(
                    get_tool_descriptions(),
                    indent=2
                )
                + "\n\nStart your investigation."
            )
        }
    ]

    # --------------------------------------------------
    # AGENT EXECUTION LOOP
    # --------------------------------------------------

    try:

        if max_tool_calls == 0:

            return finalize_investigation(
                messages,
                case,
                model
            )

        while len(case["tool_calls"]) < max_tool_calls:

            raw_response = query_gemma(
                messages,
                model=model
            )

            decision = parse_agent_response(raw_response)

            action = decision.get("action")

            # FINAL RESPONSE

            if action == "final":

                summary = decision.get("summary", "")

                reasoning = decision.get(
                    "reasoning_summary",
                    ""
                )

                if not isinstance(summary, str) or not summary.strip():
                    raise ValueError(
                        "Agent returned an empty investigation summary."
                    )

                if not isinstance(reasoning, str):
                    reasoning = ""

                case["investigation_summary"] = summary[:4000]

                case["reasoning_summary"] = reasoning[:2000]

                case["status"] = "completed"

                return case

            # TOOL REQUEST

            if action == "tool_call":

                tool_name = decision.get("tool_name")

                arguments = decision.get(
                    "arguments",
                    {}
                )

                if not isinstance(tool_name, str):
                    raise ValueError("Invalid tool name.")

                if tool_name not in TOOL_FUNCTIONS:
                    raise ValueError("Unapproved investigation tool.")

                if not isinstance(arguments, dict):
                    raise ValueError("Invalid tool arguments.")

                # Execute tool and record actual timestamps.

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
                        + json.dumps(
                            result,
                            default=str
                        )[:MAX_RESPONSE_LENGTH]
                        + "\n\nContinue investigating. "
                        "Use actual event IDs returned by tools. "
                        "Do not invent IDs. "
                        "Return a final JSON summary when ready."
                    )
                })

                continue

            raise ValueError("Unknown agent action.")

        # --------------------------------------------------
        # FINALIZATION AFTER TOOL LIMIT
        # --------------------------------------------------

        return finalize_investigation(
            messages,
            case,
            model
        )

    # --------------------------------------------------
    # ERROR HANDLING
    # --------------------------------------------------

    except Exception as error:

        case["status"] = (
            "partial"
            if case["tool_calls"]
            else "model_unavailable"
        )

        case["error"] = str(error)

        if not case["investigation_summary"]:

            case["investigation_summary"] = fallback_summary(
                alert
            )

        case["reasoning_summary"] = (
            "AI investigation could not be fully completed. "
            "Previously collected evidence has been preserved. "
            "Manual investigation may be required."
        )

        return case
