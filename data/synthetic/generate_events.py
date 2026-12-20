"""Synthetic Linux/Windows security events with planted incidents.

Writes:
  events.jsonl            20,000 events (one JSON object per line)
  planted_incidents.json  ground truth used by backend/accuracy.py
Run: python data/synthetic/generate_events.py
"""
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

SEED = 42
TOTAL_EVENTS = 20000
BASE = datetime(2026, 12, 13, tzinfo=timezone.utc)
OUT_DIR = Path(__file__).parent

rng = random.Random(SEED)
_ids = iter(rng.sample(range(100000, 1000000), TOTAL_EVENTS))  # unique ids

USERS = ["admin", "john", "alice", "bob", "system", "guest"]
INTERNAL_IPS = [f"192.168.1.{n}" for n in range(1, 61)] + [
    f"10.0.0.{n}" for n in range(1, 21)
]

BENIGN_COMMANDS = {
    "powershell_execution": [
        "Get-Process", "Get-ChildItem C:\\Users",
        "Get-Service | Where-Object Status -eq Running",
        "Get-EventLog -Newest 20 -LogName System",
    ],
    "privilege_escalation": [

        "sudo apt update", "sudo systemctl status ssh",
        "runas /user:admin notepad.exe",
    ],
    "process_execution": ["chrome.exe", "outlook.exe", "svchost.exe", "python3"],
}

WEIGHTS = {
    "login_success": 25, "login_failed": 8, "ssh_login": 12,
    "powershell_execution": 10, "file_access": 20,
    "privilege_escalation": 3, "network_connection": 12,
    "process_execution": 10,
}

events = []
incidents = []


def make(ts, event_type, user, ip, source, suspicious=False, **extra):
    event = {
        "timestamp": ts.isoformat(),
        "event_id": next(_ids),
        "source": source,
        "event_type": event_type,
        "username": user,
        "source_ip": ip,
        "suspicious": suspicious,
    }
    event.update(extra)
    events.append(event)
    return event["event_id"]



def at(hour, minute):
    return BASE + timedelta(hours=hour, minutes=minute)


def plant(inc_id, name, expected, why, ids):
    incidents.append({"id": inc_id, "name": name, "expected": expected,
                      "why": why, "event_ids": ids})


def brute_force(inc_id, ip, user, start, fails, expected, why, name):
    ids = [
        make(start + timedelta(minutes=i), "login_failed", user, ip, "Linux")
        for i in range(fails)
    ]
    ids.append(make(start + timedelta(minutes=fails + 2), "login_success",
                    user, ip, "Linux"))
    plant(inc_id, name, expected, why, ids)


def new_admin(inc_id, user, start, new_name):
    cmd = (f"net user {new_name} Passw0rd! /add && "
           f"net localgroup administrators {new_name} /add")
    eid = make(start, "privilege_escalation", user, "10.0.0.15", "Windows",
               True, command_line=cmd, process="net.exe",
               parent_process="cmd.exe")
    plant(inc_id, "New local admin account created", "TRUE_POSITIVE",
          "Account added to the administrators group from a shell", [eid])


def bad_powershell(inc_id, user, ip, start):
    cmd = ("powershell -nop -w hidden -enc "
           "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA")

    eid = make(start, "powershell_execution", user, ip, "Windows", True,
               command_line=cmd, process="powershell.exe",
               parent_process="winword.exe")
    plant(inc_id, "Encoded hidden PowerShell from Word", "TRUE_POSITIVE",
          "Encoded, hidden PowerShell started by winword.exe", [eid])


# ---- planted incidents (order interleaves categories on purpose) ----
brute_force("INC-01", "45.155.205.10", "admin", at(2, 10), 12, "TRUE_POSITIVE",
            "12 failures in 12 minutes from an external IP, then a success",
            "Brute force then successful login")
new_admin("INC-02", "temp_admin", at(3, 5), "helpdesk2")
bad_powershell("INC-03", "alice", "192.168.1.30", at(4, 40))
brute_force("INC-04", "192.168.1.44", "bob", at(9, 15), 6, "FALSE_POSITIVE",
            "Decoy: user mistyped a password 6 times, then logged in (internal IP)",
            "Decoy: forgotten password")
decoy_cmd = ("Invoke-WebRequest https://download.windowsupdate.com/patch.cab "
             "-OutFile C:\\Temp\\patch.cab")
plant("INC-05", "Decoy: scheduled patch download", "FALSE_POSITIVE",
      "Decoy: admin downloads a Windows update with Invoke-WebRequest",
      [make(at(10, 30), "powershell_execution", "admin", "192.168.1.10",
            "Windows", False, command_line=decoy_cmd,
            process="powershell.exe", parent_process="taskeng.exe")])
brute_force("INC-06", "91.240.118.33", "john", at(13, 20), 15, "TRUE_POSITIVE",
            "15 failures from an external IP, then a success",
            "Brute force then successful login")
bad_powershell("INC-07", "bob", "192.168.1.20", at(15, 5))
new_admin("INC-08", "john", at(16, 45), "backup_svc")
brute_force("INC-09", "10.0.0.7", "guest", at(18, 0), 5, "FALSE_POSITIVE",
            "Decoy: shared kiosk, 5 failures then a success (internal IP)",
            "Decoy: kiosk login")
brute_force("INC-10", "185.220.101.9", "system", at(21, 30), 20, "TRUE_POSITIVE",

            "20 failures from an external IP, then a success",
            "Brute force then successful login")
bad_powershell("INC-11", "john", "192.168.1.10", at(22, 50))

# ---- background noise (all benign, sparse failures) ----
types = list(WEIGHTS)
weights = [WEIGHTS[t] for t in types]

while len(events) < TOTAL_EVENTS:
    event_type = rng.choices(types, weights)[0]
    ts = BASE + timedelta(seconds=rng.randint(0, 86399))
    extra = {}
    if event_type in BENIGN_COMMANDS:
        command = rng.choice(BENIGN_COMMANDS[event_type])
        extra["command_line"] = command
        extra["process"] = command.split()[0]
        extra["parent_process"] = rng.choice(["explorer.exe", "bash", "services.exe"])
    make(ts, event_type, rng.choice(USERS), rng.choice(INTERNAL_IPS),
         rng.choice(["Linux", "Windows"]), False, **extra)

events.sort(key=lambda e: e["timestamp"])

with open(OUT_DIR / "events.jsonl", "w", encoding="utf-8") as file:
    for event in events:
        file.write(json.dumps(event) + "\n")

(OUT_DIR / "planted_incidents.json").write_text(
    json.dumps(incidents, indent=2), encoding="utf-8")

print(f"Wrote {len(events)} events and {len(incidents)} planted incidents.")