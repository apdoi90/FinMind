"""
Unit tests for FinMind Login Anomaly Detection (#124).
Target path in repo: packages/backend/tests/test_login_anomaly.py
"""
import unittest
from login_anomaly import AnomalyConfig, LoginAnomalyDetector


class FakeClock:
    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class TestLoginAnomalyDetector(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = FakeClock()
        self.dispatched = []
        self.detector = LoginAnomalyDetector(
            redis_client=None,
            config=AnomalyConfig(failed_threshold=3, failed_window_sec=600, rapid_ip_switch_sec=300),
            alert_callback=lambda a: self.dispatched.append(a),
            clock=self.clock,
        )

    def test_first_login_sets_baseline_without_alert(self) -> None:
        alerts = self.detector.evaluate_successful_login("u1", "203.0.113.10", "Mozilla/5.0 Chrome")
        self.assertEqual(alerts, [])
        self.assertEqual(self.detector.get_alerts("u1"), [])

    def test_same_ip_and_device_produces_no_alert(self) -> None:
        self.detector.evaluate_successful_login("u1", "203.0.113.10", "Mozilla/5.0 Chrome")
        self.clock.advance(120)
        alerts = self.detector.evaluate_successful_login("u1", "203.0.113.10", "Mozilla/5.0 Chrome")
        self.assertEqual(alerts, [])

    def test_new_ip_and_new_device_and_rapid_switch_alerts(self) -> None:
        self.detector.evaluate_successful_login("u1", "203.0.113.10", "Mozilla/5.0 Chrome")
        self.clock.advance(60)
        alerts = self.detector.evaluate_successful_login("u1", "198.51.100.42", "curl/8.4.0")
        types = {a.alert_type for a in alerts}
        self.assertEqual(types, {"NEW_IP_LOGIN", "NEW_DEVICE_LOGIN", "RAPID_IP_SWITCH"})
        self.assertEqual(len(self.dispatched), 3)

    def test_brute_force_threshold_and_window_expiry(self) -> None:
        self.assertEqual(self.detector.record_failed_login("a@b.com", "10.0.0.1", "UA", user_id="u2"), [])
        self.assertEqual(self.detector.record_failed_login("a@b.com", "10.0.0.1", "UA", user_id="u2"), [])
        alerts = self.detector.record_failed_login("a@b.com", "10.0.0.1", "UA", user_id="u2")
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].alert_type, "BRUTE_FORCE_ATTEMPT")
        self.assertEqual(alerts[0].severity, "high")

        # After window expires, counter resets
        self.clock.advance(700)
        self.assertEqual(self.detector.record_failed_login("a@b.com", "10.0.0.1", "UA", user_id="u2"), [])

    def test_acknowledge_alert(self) -> None:
        self.detector.evaluate_successful_login("u3", "1.1.1.1", "Safari")
        self.clock.advance(1000)
        alerts = self.detector.evaluate_successful_login("u3", "2.2.2.2", "Safari")
        self.assertEqual(len(alerts), 1)
        aid = alerts[0].id
        self.assertTrue(self.detector.acknowledge_alert("u3", aid))
        stored = self.detector.get_alerts("u3")
        self.assertTrue(stored[0]["acknowledged"])
        self.assertFalse(self.detector.acknowledge_alert("u3", "nonexistent"))


if __name__ == "__main__":
    unittest.main()
