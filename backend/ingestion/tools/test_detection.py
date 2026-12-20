
import sys
import unittest
from pathlib import Path

# Add project root to Python path
PROJECT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(PROJECT_ROOT))

from backend.detection import detect_threats


class TestDetectionRules(unittest.TestCase):

    def test_failed_login_detection(self):
        event = {
            "event_type": "login_failed",
            "username": "attacker",
            "source_ip": "192.168.1.100",
            "timestamp": "2026-12-18T08:00:00Z"
        }

        alerts = detect_threats([event])

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["threat"], "Failed Login Attempt")
        self.assertEqual(alerts[0]["severity"], "HIGH")

    def test_privilege_escalation_detection(self):
        event = {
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

    def test_suspicious_powershell_detection(self):
        event = {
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

    def test_normal_powershell_execution(self):
        event = {
            "event_type": "powershell_execution",
            "suspicious": False,
            "username": "employee",
            "source_ip": "192.168.1.103",
            "timestamp": "2026-12-18T08:03:00Z"
        }

        alerts = detect_threats([event])

        self.assertEqual(len(alerts), 0)

    def test_normal_network_activity(self):
        event = {
            "event_type": "normal_network_activity",
            "username": "john",
            "source_ip": "192.168.1.40",
            "timestamp": "2026-12-18T08:00:00Z"
        }

        alerts = detect_threats([event])

        self.assertEqual(len(alerts), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
