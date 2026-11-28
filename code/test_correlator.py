import unittest
import io
from contextlib import redirect_stdout
from log_correlator import correlate_logs


class TestCorrelator(unittest.TestCase):

    def check_risk(self, action, alert, timestamp, expected):
        firewall = [{
            "timestamp": "2026-11-27T10:00:00",
            "source_ip": "192.168.1.10",
            "action": action
        }]

        ids = [{
            "timestamp": timestamp,
            "source_ip": "192.168.1.10",
            "alert": alert
        }]

        output = io.StringIO()

        with redirect_stdout(output):
            correlate_logs(firewall, ids)

        self.assertIn(
            f"Risk level: {expected}",
            output.getvalue()
        )

    def test_normal_activity(self):
        self.check_risk(
            "ALLOW", "NONE",
            "2026-11-27T10:00:10", "LOW"
        )

    def test_firewall_only(self):
        self.check_risk(
            "BLOCK", "NONE",
            "2026-11-27T10:00:10", "MEDIUM"
        )

    def test_ids_only(self):
        self.check_risk(
            "ALLOW", "PORT_SCAN",
            "2026-11-27T10:00:10", "MEDIUM"
        )

    def test_correlated_alerts(self):
        self.check_risk(
            "BLOCK", "PORT_SCAN",
            "2026-11-27T10:00:30", "HIGH"
        )

    def test_boundary_60_seconds(self):
        self.check_risk(
            "BLOCK", "PORT_SCAN",
            "2026-11-27T10:01:00", "HIGH"
        )

    def test_outside_time_window(self):
        self.check_risk(
            "BLOCK", "PORT_SCAN",
            "2026-11-27T10:01:01", "MEDIUM"
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
