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
# CONFIGURATION (all optional in .env)
# ==================================================


OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434/api/chat")
DEFAULT_MODEL = os.getenv("OLLAMA_MODEL", "gemma3:4b")

# Lookups the MODEL may still ask for after the automatic ones.
MAX_TOOL_CALLS = int(os.getenv("MAX_TOOL_CALLS", "2"))

REQUEST_TIMEOUT = int(os.getenv("OLLAMA_REQUEST_TIMEOUT", "180"))
INVESTIGATION_BUDGET_SECONDS = int(
    os.getenv("INVESTIGATION_BUDGET_SECONDS", "300")
)
FINALIZE_GRACE_SECONDS = 90

NUM_CTX = int(os.getenv("OLLAMA_NUM_CTX", "4096"))
NUM_PREDICT = int(os.getenv("OLLAMA_NUM_PREDICT", "400"))
KEEP_ALIVE = os.getenv("OLLAMA_KEEP_ALIVE", "30m")


MAX_ALERT_CHARS = 3000
MAX_FACT_LINES = 15
TRACE_CLIP = 4000

VALID_VERDICTS = {"TRUE_POSITIVE", "FALSE_POSITIVE", "NEEDS_REVIEW"}

# Arguments the model may supply. Everything else is filled in by code.
TOOL_ARGUMENTS = {
    "get_alert_details": {"event_id"},
    "search_user_events": {"username", "limit"},
    "search_ip_events": {"source_ip", "limit"},
    "get_event_evidence": {"event_id"},
    "search_around_alert": {"minutes"},
    "process_tree": {"minutes"},
    "ip_reputation": {"source_ip"},

    "lookup_past_cases": set()
}

TOOL_HELP = {
    "search_user_events": 'arguments {"username": "<alert username>", "limit": 20}: all events for the alert user',
    "search_ip_events": 'arguments {"source_ip": "<alert ip>", "limit": 20}: all events for the alert IP',
    "search_around_alert": 'arguments {"minutes": 30}: events for the same user or IP around the alert time',
    "process_tree": 'arguments {"minutes": 15}: process activity of the alert user around the alert time',
    "get_event_evidence": 'arguments {"event_id": <id already shown above>}: one original log line'
}


def get_utc_timestamp():
    return datetime.now(timezone.utc).isoformat()



def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _clip(value, limit=TRACE_CLIP):
    text = value if isinstance(value, str) else json.dumps(
        value, default=str
    )
    return text if len(text) <= limit else text[:limit] + " ...[truncated]"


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
        "ai_assessment": None,
        "evidence_citations": [],
        "tool_calls": [],
        "tool_results": [],
        "evidence_refs": [],
        "agent_trace": {
            "steps": [],
            "totals": {

                "model_calls": 0,
                "tool_calls": 0,
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "duration_ms": 0
            }
        },
        "error": None
    }


def prepare_alert(alert):
    if not isinstance(alert, dict):
        raise ValueError("Alert must be a dictionary.")

    return json.dumps(

        alert, separators=(",", ":"), default=str
    )[:MAX_ALERT_CHARS]


# ==================================================
# OLLAMA CONNECTION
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
            request, timeout=timeout or REQUEST_TIMEOUT

        ) as response:
            data = json.loads(response.read().decode("utf-8"))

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

    content = data.get("message", {}).get("content", "")

    if not content:
        raise ValueError("The model returned an empty response.")

    return {
        "content": content,
        "prompt_tokens": data.get("prompt_eval_count", 0),
        "completion_tokens": data.get("eval_count", 0)
    }



def parse_agent_response(content):
    if not isinstance(content, str):
        raise ValueError("Model response must be text.")

    try:
        result = json.loads(content)

    except json.JSONDecodeError:
        start, end = content.find("{"), content.rfind("}")

        if start == -1 or end <= start:
            raise ValueError("Invalid model JSON response.")

        try:
            result = json.loads(content[start:end + 1])
        except json.JSONDecodeError:

            raise ValueError("Invalid model JSON response.")

    if not isinstance(result, dict):
        raise ValueError("Agent response must be a JSON object.")

    return result


# ==================================================
# COMPACT TEXT FOR THE MODEL (fewer tokens than raw JSON)
# ==================================================

def _event_line(item):
    event = item.get("event", {}) or {}
    evidence = item.get("evidence", {}) or {}


    line = (
        f"line {evidence.get('line', '?')} | "
        f"event {event.get('event_id')} | {event.get('timestamp')} | "
        f"{event.get('event_type')} | user={event.get('username')} | "
        f"ip={event.get('source_ip')} | flagged={event.get('suspicious')}"
    )

    for field in ("command_line", "process", "parent_process"):
        if event.get(field):
            line += f" | {field}={str(event[field])[:120]}"

    return line


def describe_result(tool_name, result):
    if not isinstance(result, dict):

        return "No result."

    if result.get("success") is not True:
        return "FAILED: " + str(
            result.get("error") or result.get("message") or "unknown error"
        )

    if tool_name in ("get_alert_details", "get_event_evidence"):
        return _event_line(result)

    if tool_name == "ip_reputation":
        if result.get("listed"):
            return (
                f"IP {result['source_ip']} IS on the local known-bad list "
                f"(category: {result.get('category')})."
            )


        extra = f" {result['note']}" if result.get("note") else ""
        kind = "private" if result.get("is_private") else "public"
        return (
            f"IP {result['source_ip']} ({kind}) is not on the local "
            f"known-bad list.{extra}"
        )

    if tool_name == "lookup_past_cases":
        cases = result.get("cases", [])

        if not cases:
            return "No related past cases."

        return "\n".join(
            f"case {str(c.get('case_id'))[:8]} | {c.get('created_at')} | "

            f"{c.get('threat')} | analyst verdict={c.get('analyst_verdict')}"
            for c in cases
        )

    events = result.get("events")

    if isinstance(events, list):
        lines = [
            f"{result.get('returned', len(events))} of "
            f"{result.get('total_matches', len(events))} events shown"
        ]
        lines += [_event_line(item) for item in events[:MAX_FACT_LINES]]

        if result.get("note"):
            lines.append(result["note"])


        return "\n".join(lines)

    return json.dumps(result, separators=(",", ":"), default=str)[:1500]


# ==================================================
# EVIDENCE COLLECTION
# ==================================================

def collect_evidence(case, result):
    if not isinstance(result, dict):
        return

    found = []

    if isinstance(result.get("evidence"), dict):

        found.append(result["evidence"])

    events = result.get("events", [])

    if isinstance(events, list):
        for item in events:
            if isinstance(item, dict) and isinstance(item.get("evidence"), dict):
                found.append(item["evidence"])

    known = {
        (ref.get("file"), ref.get("line"), str(ref.get("event_id")))
        for ref in case["evidence_refs"]
    }

    for ref in found:
        key = (ref.get("file"), ref.get("line"), str(ref.get("event_id")))


        if key not in known:
            known.add(key)
            case["evidence_refs"].append(ref)


# ==================================================
# FALLBACK TEXT
# ==================================================

def fallback_summary(alert):
    if not isinstance(alert, dict):
        return "Alert received. Manual investigation required."

    return (
        "Automated AI investigation could not be completed. "

        f"Incoming alert severity: {alert.get('severity', 'Unknown')}. "
        f"Reported threat: {alert.get('threat', 'Unknown')}. "
        f"Username: {alert.get('username', 'Unknown')}. "
        f"Source IP: {alert.get('source_ip', 'Unknown')}. "
        "No unverified findings should be treated as confirmed. "
        "Manual investigation is required."
    )


SYSTEM_PROMPT = """You are a SOC triage agent for a small office.
Use only the evidence you are given and the read-only lookups listed.
Reply with exactly one JSON object and nothing else.

To request a lookup:
{"action":"tool_call","tool_name":"...","arguments":{...}}


To finish:
{"action":"final","verdict":"TRUE_POSITIVE or FALSE_POSITIVE or NEEDS_REVIEW","confidence":0-100,"summary":"...","reasoning_summary":"...","evidence_event_ids":[...]}

Rules:
1. Cite only event ids that appear in the evidence below. Never invent ids.
2. summary: under 100 words. Say what the logs show (who, from where, when, what happened next) and what is still unknown.
3. A flagged=True field is not proof by itself. A known-bad IP, a burst of failures followed by a success, or encoded PowerShell is stronger evidence.
4. Internal IPs and accounts such as "system" can be normal. Say so when the evidence is thin.
5. Lower the confidence when evidence is thin. Use NEEDS_REVIEW when unsure.
6. Never reveal private chain-of-thought. No commands, no write actions."""


# ==================================================
# ONE INVESTIGATION RUN
# ==================================================


class Run:
    def __init__(self, case, alert, model):
        self.case = case
        self.alert = alert
        self.model = model
        self.messages = []
        self.logged = 0
        self.seen = {}
        self.facts = []
        self.started = time.monotonic()
        self.soft_deadline = self.started + INVESTIGATION_BUDGET_SECONDS
        self.hard_deadline = self.soft_deadline + FINALIZE_GRACE_SECONDS

    # ---------- trace ----------

    def _add_step(self, step):

        trace = self.case["agent_trace"]
        step["step"] = len(trace["steps"]) + 1
        trace["steps"].append(step)

        totals = trace["totals"]

        if step["type"] == "model":
            totals["model_calls"] += 1
            totals["prompt_tokens"] += step.get("prompt_tokens", 0) or 0
            totals["completion_tokens"] += step.get("completion_tokens", 0) or 0
        else:
            totals["tool_calls"] += 1

    def finish(self):
        self.case["agent_trace"]["totals"]["duration_ms"] = round(
            (time.monotonic() - self.started) * 1000

        )

    # ---------- messages ----------

    def add_assistant(self, content):
        self.messages.append({"role": "assistant", "content": content})
        self.logged = len(self.messages)   # already shown as the step response

    def add_user(self, content):
        self.messages.append({"role": "user", "content": content})

    def ask_model(self, deadline):
        remaining = deadline - time.monotonic()

        if remaining < 15:
            raise TimeoutError("Investigation time budget exhausted.")


        delta = self.messages[self.logged:]
        self.logged = len(self.messages)

        step = {
            "type": "model",
            "model": self.model,
            "started_at": get_utc_timestamp(),
            "prompt_messages": [
                {"role": m["role"], "content": _clip(m["content"])}
                for m in delta
            ]
        }

        clock = time.monotonic()


        try:
            reply = query_gemma(
                self.messages,
                model=self.model,
                timeout=min(REQUEST_TIMEOUT, remaining)
            )

        except Exception as error:
            step["error"] = str(error)
            step["duration_ms"] = round((time.monotonic() - clock) * 1000)
            self._add_step(step)
            raise

        step["response"] = _clip(reply["content"])
        step["prompt_tokens"] = reply["prompt_tokens"]
        step["completion_tokens"] = reply["completion_tokens"]

        step["duration_ms"] = round((time.monotonic() - clock) * 1000)
        self._add_step(step)

        return reply["content"]

    # ---------- tools ----------

    def _remember(self, event, evidence):
        event_id = event.get("event_id")

        if _is_int(event_id):
            self.seen[event_id] = {"event": event, "evidence": evidence}

    def note_seen(self, result):
        if not isinstance(result, dict):
            return


        if isinstance(result.get("event"), dict) and isinstance(
            result.get("evidence"), dict
        ):
            self._remember(result["event"], result["evidence"])

        events = result.get("events")

        if isinstance(events, list):
            for item in events:
                if (
                    isinstance(item, dict)
                    and isinstance(item.get("event"), dict)
                    and isinstance(item.get("evidence"), dict)
                ):
                    self._remember(item["event"], item["evidence"])


    def build_call_arguments(self, tool_name, arguments):
        if tool_name not in TOOL_FUNCTIONS:
            raise ValueError("Unapproved investigation tool.")

        if not isinstance(arguments, dict):
            raise ValueError("Tool arguments must be an object.")

        if set(arguments) - TOOL_ARGUMENTS[tool_name]:
            raise ValueError("Unexpected tool arguments.")

        alert = self.alert
        call = dict(arguments)

        if "limit" in call:
            limit = call["limit"]


            if not _is_int(limit) or not 1 <= limit <= 100:
                raise ValueError("Limit must be between 1 and 100.")

        if "minutes" in call:
            minutes = call["minutes"]

            if not _is_int(minutes) or not 1 <= minutes <= 120:
                raise ValueError("minutes must be between 1 and 120.")

        if tool_name == "get_alert_details":
            alert_id = alert.get("event_id")

            if not _is_int(alert_id) or call.get("event_id") != alert_id:
                raise ValueError(
                    "Event ID must come directly from the incoming alert."

                )

        elif tool_name == "get_event_evidence":
            if call.get("event_id") not in self.seen:
                raise ValueError(
                    "Evidence retrieval needs an event ID already shown "
                    "in earlier results."
                )

        elif tool_name == "search_user_events":
            name = call.get("username")

            if (
                not isinstance(name, str)
                or not isinstance(alert.get("username"), str)
                or name.casefold() != alert["username"].casefold()

            ):
                raise ValueError("Username must match the incoming alert.")

        elif tool_name in ("search_ip_events", "ip_reputation"):
            if (
                not isinstance(call.get("source_ip"), str)
                or call["source_ip"] != alert.get("source_ip")
            ):
                raise ValueError("Source IP must match the incoming alert.")

        elif tool_name == "search_around_alert":
            call.setdefault("minutes", 10)
            call.update(
                timestamp=alert.get("timestamp"),
                username=alert.get("username"),
                source_ip=alert.get("source_ip")

            )

        elif tool_name == "process_tree":
            call.setdefault("minutes", 15)
            call.update(
                timestamp=alert.get("timestamp"),
                username=alert.get("username")
            )

        elif tool_name == "lookup_past_cases":
            call.update(
                username=alert.get("username"),
                source_ip=alert.get("source_ip"),
                exclude_case_id=self.case["case_id"]
            )


        return call

    def run_tool(self, tool_name, arguments, origin):
        started_at = get_utc_timestamp()
        clock = time.monotonic()
        call = arguments

        try:
            call = self.build_call_arguments(tool_name, arguments)
            result = execute_tool(tool_name, call)

            if not isinstance(result, dict):
                result = {"success": False, "error": "Invalid tool response."}

        except Exception as error:
            result = {"success": False, "error": str(error)}


        duration_ms = round((time.monotonic() - clock) * 1000, 2)
        completed_at = get_utc_timestamp()
        success = result.get("success") is True

        self.case["tool_calls"].append({
            "tool_name": tool_name,
            "arguments": call,
            "success": success,
            "origin": origin,
            "timestamp": started_at,
            "started_at": started_at,
            "completed_at": completed_at,
            "duration_ms": duration_ms
        })


        self.case["tool_results"].append({
            "tool_name": tool_name,
            "result": result,
            "timestamp": started_at,
            "started_at": started_at,
            "completed_at": completed_at,
            "duration_ms": duration_ms
        })

        collect_evidence(self.case, result)
        self.note_seen(result)

        self._add_step({
            "type": "tool",
            "tool_name": tool_name,
            "origin": origin,

            "arguments": call,
            "success": success,
            "started_at": started_at,
            "duration_ms": duration_ms,
            "result": _clip(result)
        })

        text = describe_result(tool_name, result)

        if origin == "auto":
            self.facts.append(f"[{tool_name}]\n{text}")

        return text

    # ---------- conversation ----------


    def collect_initial_facts(self):
        alert = self.alert

        if _is_int(alert.get("event_id")):
            self.run_tool(
                "get_alert_details",
                {"event_id": alert["event_id"]},
                "auto"
            )

        self.run_tool("search_around_alert", {"minutes": 10}, "auto")

        if isinstance(alert.get("source_ip"), str):
            self.run_tool(
                "ip_reputation",
                {"source_ip": alert["source_ip"]},

                "auto"
            )

        self.run_tool("lookup_past_cases", {}, "auto")

    def start_conversation(self, max_tool_calls):
        tools_text = "\n".join(
            f"- {name}: {text}" for name, text in TOOL_HELP.items()
        )

        self.messages = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {
                "role": "user",
                "content": (
                    "ALERT:\n" + prepare_alert(self.alert)

                    + "\n\nEVIDENCE COLLECTED AUTOMATICALLY "
                    "(read-only lookups):\n"
                    + "\n\n".join(self.facts)
                    + f"\n\nOPTIONAL LOOKUPS (at most {max_tool_calls}):\n"
                    + tools_text
                    + "\n\nReturn your final JSON now unless one more "
                    "lookup is truly needed."
                )
            }
        ]

    # ---------- results ----------

    def _citations(self, ids):
        citations = []


        for event_id in ids:
            entry = self.seen[event_id]
            event, evidence = entry["event"], entry["evidence"]
            citations.append({
                "event_id": event_id,
                "file": evidence.get("file"),
                "line": evidence.get("line"),
                "event_type": event.get("event_type"),
                "timestamp": event.get("timestamp")
            })

        return citations

    def complete(self, decision):
        verdict = str(decision.get("verdict", "")).upper().strip()


        if verdict not in VALID_VERDICTS:
            raise ValueError(
                "verdict must be TRUE_POSITIVE, FALSE_POSITIVE or NEEDS_REVIEW."
            )

        confidence = decision.get("confidence")

        if isinstance(confidence, bool) or not isinstance(
            confidence, (int, float)
        ):
            raise ValueError("confidence must be a number from 0 to 100.")

        confidence = max(0, min(100, int(round(confidence))))

        summary = decision.get("summary")


        if not isinstance(summary, str) or not summary.strip():
            raise ValueError("summary must not be empty.")

        reasoning = decision.get("reasoning_summary")
        reasoning = reasoning.strip() if isinstance(reasoning, str) else ""

        ids = []
        raw_ids = decision.get("evidence_event_ids")

        if isinstance(raw_ids, list):
            for value in raw_ids:
                if isinstance(value, str) and value.strip().isdigit():
                    value = int(value.strip())

                if _is_int(value) and value in self.seen and value not in ids:
                    ids.append(value)


        alert_id = self.alert.get("event_id")

        if not ids and alert_id in self.seen:
            ids.append(alert_id)

        citations = self._citations(ids)
        summary = summary.strip()

        if citations:
            summary += "\n\nEvidence cited: " + "; ".join(
                f"{c['file']} line {c['line']} (event {c['event_id']}, "
                f"{c['event_type']})"
                for c in citations
            ) + "."
            status = "completed"

        else:
            summary += (
                "\n\nEvidence limitation: no original log line was retrieved. "
                "Findings are unverified."
            )
            status = "partial"

        case = self.case
        case["investigation_summary"] = summary[:4000]
        case["reasoning_summary"] = reasoning[:2000]
        case["ai_assessment"] = {
            "verdict": verdict,
            "confidence": confidence,
            "model": self.model,
            "evidence_event_ids": ids
        }

        case["evidence_citations"] = citations
        case["status"] = status
        case["error"] = None

    def evidence_report(self):
        alert = self.alert
        lines = [
            "Evidence-based report (no AI verdict was produced).",
            "",
            f"Reported threat: {alert.get('threat', 'Unknown')}.",
            f"Severity: {alert.get('severity', 'Unknown')}.",
            f"Username: {alert.get('username', 'Unknown')}.",
            f"Source IP: {alert.get('source_ip', 'Unknown')}.",
            f"Events examined: {len(self.seen)}."
        ]


        for event_id, entry in list(self.seen.items())[:10]:
            lines.append(
                f"- {entry['evidence'].get('file')} line "
                f"{entry['evidence'].get('line')}: "
                + _event_line(entry).split(" | ", 1)[1]
            )

        lines += [
            "",
            "A flag or a matching event alone does not prove malicious "
            "activity. An analyst must verify before a verdict is set."
        ]

        return "\n".join(lines)

    def mark_untriaged(self, reason):

        case = self.case
        case["status"] = "untriaged"
        case["error"] = reason
        case["ai_assessment"] = {
            "verdict": "UNTRIAGED",
            "confidence": 0,
            "model": self.model,
            "evidence_event_ids": []
        }
        case["investigation_summary"] = (
            self.evidence_report() if self.seen
            else fallback_summary(self.alert)
        )
        case["reasoning_summary"] = (
            "The AI step did not finish, so this case is untriaged. "
            "The lookups that did run are saved in the agent trace."

        )

    # ---------- main loop ----------

    def execute(self, max_tool_calls):
        self.collect_initial_facts()
        self.start_conversation(max_tool_calls)

        used = 0
        bad = 0
        done = set()

        for _ in range(max_tool_calls * 2 + 4):
            if time.monotonic() >= self.soft_deadline:
                break


            raw = self.ask_model(self.soft_deadline)
            self.add_assistant(raw)

            try:
                decision = parse_agent_response(raw)

                if decision.get("action") == "final":
                    self.complete(decision)
                    return

            except ValueError as error:
                bad += 1

                if bad >= 3:
                    break


                self.add_user(
                    f"Your reply was rejected: {error} "
                    "Reply with one valid JSON object."
                )
                continue

            if decision.get("action") == "tool_call" and used < max_tool_calls:
                name = decision.get("tool_name")
                arguments = decision.get("arguments", {})
                signature = json.dumps(
                    [name, arguments], sort_keys=True, default=str
                )

                if signature in done:
                    bad += 1


                    if bad >= 3:
                        break

                    self.add_user(
                        "That identical lookup was already done. "
                        "Return the final JSON."
                    )
                    continue

                done.add(signature)
                text = self.run_tool(name, arguments, "model")
                used += 1

                self.add_user(
                    f"RESULT of {name}:\n{text}\n\n"
                    "Return the final JSON now, or one more lookup only "

                    "if truly needed."
                )
                continue

            bad += 1

            if bad >= 3:
                break

            self.add_user(
                "Lookup limit reached or invalid action. "
                "Return the final JSON now."
            )

        self.force_final()


    def force_final(self):
        self.add_user(
            "Stop investigating. Return only the final JSON object: "
            '{"action":"final","verdict":"...","confidence":0-100,'
            '"summary":"...","reasoning_summary":"...",'
            '"evidence_event_ids":[...]}'
        )

        raw = self.ask_model(self.hard_deadline)
        self.add_assistant(raw)

        decision = parse_agent_response(raw)

        if decision.get("action") != "final":
            raise ValueError("The model did not return a final response.")


        self.complete(decision)


# ==================================================
# PUBLIC ENTRY POINT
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

        if not 0 <= max_tool_calls <= 5:
            raise ValueError("max_tool_calls must be between 0 and 5.")

    except (ValueError, TypeError) as error:
        case["status"] = "failed"
        case["error"] = str(error)
        case["investigation_summary"] = fallback_summary(alert)
        return case

    run = Run(case, alert, model)


    try:
        run.execute(max_tool_calls)

    except Exception as error:
        run.mark_untriaged(str(error))

    finally:
        run.finish()

    return case