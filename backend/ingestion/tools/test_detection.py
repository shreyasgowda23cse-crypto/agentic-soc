import sys
import unittest
from pathlib import Path

# Add project root to Python path
PROJECT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(PROJECT_ROOT))

from backend.detection import detect_threats


def failed_login(event_id, minute, ip="203.0.113.9", user="attacker"):
    return {
        "event_id": event_id,
        "event_type": "login_failed",
        "username": user,
        "source_ip": ip,
        "timestamp": f"2026-12-18T08:{minute:02d}:00Z"
    }


class TestDetectionRules(unittest.TestCase):

    # ---------- brute force rules ----------

    def test_single_failed_login_raises_no_alert(self):
        alerts = detect_threats([failed_login(1, 0)])

        self.assertEqual(len(alerts), 0)

    def test_four_failed_logins_raise_no_alert(self):
        events = [failed_login(10 + i, i) for i in range(4)]

        self.assertEqual(len(detect_threats(events)), 0)

    def test_failed_login_burst_raises_brute_force_alert(self):
        events = [failed_login(100 + i, i) for i in range(6)]

        alerts = detect_threats(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "AUTH-001")
        self.assertEqual(alerts[0]["threat"], "Brute Force Login Attempts")
        self.assertEqual(alerts[0]["severity"], "HIGH")
        self.assertEqual(alerts[0]["failed_attempts"], 6)

    def test_failures_spread_out_do_not_form_a_burst(self):
        # 5 failures, each 20 minutes apart: no single burst of 5.
        events = [
            {
                "event_id": 200 + i,
                "event_type": "login_failed",
                "username": "john",
                "source_ip": "203.0.113.20",
                "timestamp": f"2026-12-18T{8 + (i * 20) // 60:02d}:{(i * 20) % 60:02d}:00Z"
            }
            for i in range(5)
        ]

        self.assertEqual(len(detect_threats(events)), 0)

    def test_success_after_brute_force_raises_critical_alert(self):
        events = [failed_login(300 + i, i) for i in range(6)]
        events.append({
            "event_id": 399,
            "event_type": "login_success",
            "username": "attacker",
            "source_ip": "203.0.113.9",
            "timestamp": "2026-12-18T08:10:00Z"
        })

        alerts = detect_threats(events)
        rules = {alert["rule_id"] for alert in alerts}

        self.assertEqual(rules, {"AUTH-001", "AUTH-002"})

        success_alert = next(a for a in alerts if a["rule_id"] == "AUTH-002")
        self.assertEqual(success_alert["severity"], "CRITICAL")
        self.assertEqual(success_alert["event_id"], 399)

    # ---------- privilege escalation ----------

    def test_privilege_escalation_detection(self):
        event = {
            "event_id": 400,
            "event_type": "privilege_escalation",
            "username": "admin",
            "source_ip": "192.168.1.101",
            "timestamp": "2026-12-18T08:01:00Z",
            "suspicious": True
        }

        alerts = detect_threats([event])

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["threat"], "Privilege Escalation")
        self.assertEqual(alerts[0]["severity"], "CRITICAL")
        self.assertEqual(alerts[0]["event_id"], 400)

    def test_new_admin_command_raises_alert(self):
        event = {
            "event_id": 401,
            "event_type": "privilege_escalation",
            "username": "temp_admin",
            "source_ip": "10.0.0.15",
            "timestamp": "2026-12-18T08:01:00Z",
            "suspicious": False,
            "command_line": "net localgroup administrators helpdesk2 /add"
        }

        alerts = detect_threats([event])

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "PRIV-001")

    def test_benign_sudo_command_raises_no_alert(self):
        event = {
            "event_id": 402,
            "event_type": "privilege_escalation",
            "username": "john",
            "source_ip": "192.168.1.10",
            "timestamp": "2026-12-18T08:01:00Z",
            "suspicious": False,
            "command_line": "sudo systemctl status ssh"
        }

        self.assertEqual(len(detect_threats([event])), 0)

    # ---------- PowerShell ----------

    def test_suspicious_powershell_detection(self):
        event = {
            "event_id": 500,
            "event_type": "powershell_execution",
            "suspicious": True,
            "username": "user1",
            "source_ip": "192.168.1.102",
            "timestamp": "2026-12-18T08:02:00Z"
        }

        alerts = detect_threats([event])

        self.assertEqual(len(alerts), 1)
        self.assertEqual(
            alerts[0]["threat"],
            "Suspicious PowerShell Execution"
        )
        self.assertEqual(alerts[0]["severity"], "HIGH")

    def test_encoded_powershell_command_raises_alert(self):
        event = {
            "event_id": 501,
            "event_type": "powershell_execution",
            "suspicious": False,
            "username": "alice",
            "source_ip": "192.168.1.30",
            "timestamp": "2026-12-18T08:02:00Z",
            "command_line": "powershell -nop -w hidden -enc SQBFAFgA"
        }

        alerts = detect_threats([event])

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "PS-001")

    def test_normal_powershell_execution(self):
        event = {
            "event_id": 502,
            "event_type": "powershell_execution",
            "suspicious": False,
            "username": "employee",
            "source_ip": "192.168.1.103",
            "timestamp": "2026-12-18T08:03:00Z"
        }

        self.assertEqual(len(detect_threats([event])), 0)

    def test_benign_powershell_command_raises_no_alert(self):
        event = {
            "event_id": 503,
            "event_type": "powershell_execution",
            "suspicious": False,
            "username": "admin",
            "source_ip": "192.168.1.10",
            "timestamp": "2026-12-18T08:03:00Z",
            "command_line": "Get-Process"
        }

        self.assertEqual(len(detect_threats([event])), 0)

    # ---------- other ----------

    def test_normal_network_activity(self):
        event = {
            "event_id": 600,
            "event_type": "normal_network_activity",
            "username": "john",
            "source_ip": "192.168.1.40",
            "timestamp": "2026-12-18T08:00:00Z"
        }

        self.assertEqual(len(detect_threats([event])), 0)

    def test_every_alert_carries_the_triggering_event_id(self):
        events = [failed_login(700 + i, i) for i in range(5)]

        for alert in detect_threats(events):
            self.assertIsNotNone(alert["event_id"])


if __name__ == "__main__":
    unittest.main(verbosity=2)