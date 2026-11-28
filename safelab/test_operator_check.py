import json
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import operator_check as op
from test_project_ledger import URL, NOW, report, held


class ManualOperatorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = op.ledger.open_ledger(self.temp.name)
        self.addCleanup(self.db.close)
        op.ledger.register(self.db, "app", URL, 30, "test-only", NOW, True)

    @patch("operator_check.collect")
    def test_denied_before_network(self, collect):
        for key, ack, now in [("app", False, NOW), ("unknown", True, NOW),
                              ("app", True, NOW+30*86400)]:
            with self.subTest(key=key, ack=ack), self.assertRaises(ValueError):
                op.observe(self.db, key, "v1", ack, clock=lambda: now)
        op.ledger.revise(self.db, "app", None, "revoked", NOW, True, True)
        with self.assertRaises(ValueError):
            op.observe(self.db, "app", "v1", True, clock=lambda: NOW)
        collect.assert_not_called()

    @patch("operator_check.collect", return_value=report())
    def test_one_registered_url_and_durable_history(self, collect):
        result = op.observe(self.db, "app", "v1", True, clock=lambda: NOW)
        collect.assert_called_once_with(URL)
        self.assertEqual(result["verdict"], "OBSERVED_ONLY")
        self.assertFalse(result["release_authorized"])
        row = op.ledger.observation(self.db, "app", result["observation"])
        self.assertEqual(row["revision"], 1)
        events = self.db.execute("SELECT kind,details FROM events ORDER BY id").fetchall()
        self.assertEqual([e[0] for e in events], ["ENROLL", "MANUAL_CHECK_REQUESTED", "MANUAL_CHECK_FINISHED"])
        self.assertEqual(json.loads(events[-1][1])["request"], 2)

    @patch("operator_check.collect")
    def test_revoked_during_check_holds(self, collect):
        def revoke(url):
            op.ledger.revise(self.db, "app", None, "revoked", NOW, True, True)
            return report()
        collect.side_effect = revoke
        result = op.observe(self.db, "app", "v1", True, clock=lambda: NOW)
        self.assertEqual(result["verdict"], "HOLD")
        self.assertFalse(result["enrollment_unchanged"])
        with self.assertRaises(ValueError):
            op.ledger.set_baseline(self.db, "app", result["observation"], NOW, True)

    @patch("operator_check.collect", return_value=held())
    def test_failure_retained(self, collect):
        result = op.observe(self.db, "app", "v1", True, clock=lambda: NOW)
        self.assertEqual(result["verdict"], "HOLD")
        self.assertEqual(json.loads(op.ledger.observation(self.db, "app", result["observation"])["report"])["verdict"], "HOLD")

    @patch("operator_check.subprocess.run")
    def test_fixed_child_timeout_and_result_validation(self, run):
        run.return_value = subprocess.CompletedProcess([], 0, stdout=json.dumps(report()).encode(), stderr=b"")
        self.assertEqual(op.collect(URL)["verdict"], "OBSERVED_ONLY")
        args, kwargs = run.call_args
        self.assertEqual(args[0][-3:], ["--url", URL, "--owner-authorized"])
        self.assertEqual(args[0][1], "-I")
        self.assertTrue(args[0][2].endswith("/url_check.py"))
        self.assertEqual(kwargs["timeout"], op.TIMEOUT_SECONDS)
        self.assertFalse(kwargs["shell"])
        for code, payload in [(0, report(url="https://other.example.com/")), (1, report()),
                              (0, held()), (2, report()), (0, dict(report(), release_authorized=True))]:
            run.return_value = subprocess.CompletedProcess([], code, stdout=json.dumps(payload).encode(), stderr=b"")
            self.assertEqual(op.collect(URL)["verdict"], "HOLD")
        run.side_effect = subprocess.TimeoutExpired([], 15)
        self.assertEqual(op.collect(URL)["verdict"], "HOLD")


if __name__ == "__main__":
    unittest.main()
