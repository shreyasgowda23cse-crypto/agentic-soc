import argparse
import json
import time
from pathlib import Path

from backend.agent import investigate_alert
from backend.detection import detect_threats
from backend.ingestion import ingest_events

TRUTH = Path("data/synthetic/planted_incidents.json")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--max", type=int, default=0, help="limit agent runs")
    args = parser.parse_args()


    incidents = json.loads(TRUTH.read_text(encoding="utf-8"))
    owner = {eid: inc for inc in incidents for eid in inc["event_ids"]}

    alerts = detect_threats(ingest_events())
    by_inc, background = {}, []

    for alert in alerts:
        inc = owner.get(alert.get("event_id"))
        if inc:
            by_inc.setdefault(inc["id"], []).append(alert)
        else:
            background.append(alert)

    detect_rows, picks = [], []
    for inc in incidents:

        found = by_inc.get(inc["id"], [])
        rules = ", ".join(sorted({a["rule_id"] for a in found})) or "none"
        if inc["expected"] == "TRUE_POSITIVE":
            result = "detected" if found else "MISSED"
        else:
            result = "rule false positive" if found else "correctly quiet"
        detect_rows.append(f"| {inc['id']} | {inc['name']} | {inc['expected']} | {rules} | {result} |")
        if found:
            picks.append((inc, found[0]))

    if args.max:
        picks = picks[:args.max]

    agent_rows, hits, untriaged = [], 0, 0
    miss_notes = []


    for inc, alert in picks:
        clock = time.monotonic()
        case = investigate_alert(alert, max_tool_calls=1)
        seconds = round(time.monotonic() - clock)
        assessment = case.get("ai_assessment") or {}
        verdict = assessment.get("verdict", "NONE")
        ok = verdict == inc["expected"]
        hits += ok
        untriaged += case.get("status") == "untriaged"
        agent_rows.append(
            f"| {inc['id']} | {alert['rule_id']} | {inc['expected']} | "
            f"{verdict} ({assessment.get('confidence', 0)}%) | "
            f"{'match' if ok else 'MISS'} | {case.get('status')} | {seconds}s |"
        )
        if not ok:
            miss_notes.append(f"- {inc['id']} ({inc['name']}): expected {inc['expected']}, "

                              f"agent said {verdict}. Truth: {inc['why']}. "
                              f"TODO: add what the agent's summary got wrong.")
        print(agent_rows[-1], flush=True)

    out = [
        "# Triage accuracy",
        "",
        "Ground truth comes from the generator (`data/synthetic/planted_incidents.json`), "
        "not from the detection rules.",
        "",
        "## 1. Detection rules vs planted incidents",
        "",
        "| ID | Incident | Truth | Rules fired | Result |",
        "|---|---|---|---|---|",
        *detect_rows,
        "",

        f"Rule alerts on non-planted events: {len(background)}.",
        "",
        "## 2. Agent verdicts (one alert per incident)",
        "",
        f"Matches: {hits}/{len(picks)}. Untriaged: {untriaged}.",
        "",
        "| ID | Rule | Truth | Agent verdict | Result | Status | Time |",
        "|---|---|---|---|---|---|---|",
        *agent_rows,
        "",
        "## 3. Misses and false positives explained",
        "",
        *(miss_notes or ["- No agent misses in this sample."]),
        "- Rule false positives are the decoy rows above (internal-IP failed-login bursts, "
        "a patch download using Invoke-WebRequest). The rules cannot tell these from attacks; "
        "the agent is expected to downgrade them using the internal IP and parent process.",

        "- The sample is small because the model runs on CPU (1 to 2 minutes per alert).",
    ]

    Path("docs").mkdir(exist_ok=True)
    Path("docs/accuracy.md").write_text("\n".join(out), encoding="utf-8")
    print("Wrote docs/accuracy.md")


if __name__ == "__main__":
    main()