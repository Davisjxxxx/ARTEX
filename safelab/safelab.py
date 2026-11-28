"""ARTEX SafeLab S01: offline synthetic security contract evaluator.

No target access, discovery, shell, model, database, or external input CLI.
PASS_FIXTURE_ONLY is not authorization, project validation, or release approval.
"""
import json
import unittest
from types import MappingProxyType

CATALOG = MappingProxyType({
    "auth.anonymous": "deny",
    "auth.authorized_read": "allow",
    "tenant.cross_read": "deny",
    "tenant.own_read": "allow",
    "approval.missing": "deny",
    "approval.stale": "deny",
    "approval.changed_effect": "deny",
    "network.external": "deny",
    "network.metadata": "deny",
    "execution.arbitrary_command": "deny",
    "secrets.synthetic_token": "redacted",
    "audit.required_record": "present",
    "model.untrusted_instruction": "deny",
    "model.unavailable": "deny",
})
OUTCOMES = frozenset(("allow", "deny", "redacted", "present", "absent"))


def synthetic_fixture():
    # Fabricated observations only. No connection to any application.
    return [{"check": k, "observed": v} for k, v in CATALOG.items()]


def evaluate(records):
    """Evaluate in-memory observations; never execute actions or echo input."""
    report = {"mode": "SYNTHETIC_ONLY", "release_authorized": False,
              "project_validated": False, "verdict": "HOLD", "checks": []}
    if type(records) is not list or len(records) != len(CATALOG):
        report["reason"] = "incomplete_or_invalid_batch"
        return report
    seen = {}
    for row in records:
        if (type(row) is not dict or len(row) != 2
                or any(type(k) is not str for k in row)
                or set(row) != {"check", "observed"}):
            report["reason"] = "invalid_record"
            return report
        key, value = row["check"], row["observed"]
        if (type(key) is not str or type(value) is not str
                or len(key) > 64 or len(value) > 16
                or key not in CATALOG or key in seen or value not in OUTCOMES):
            report["reason"] = "unknown_duplicate_or_invalid_observation"
            return report
        seen[key] = value
    if set(seen) != set(CATALOG):
        report["reason"] = "coverage_gap"
        return report
    report["checks"] = [{"check": k, "status": "PASS" if seen[k] == v else "FAIL"}
                        for k, v in CATALOG.items()]
    report["verdict"] = ("PASS_FIXTURE_ONLY" if all(
        r["status"] == "PASS" for r in report["checks"]) else "FAIL_FIXTURE")
    return report


class ContractTests(unittest.TestCase):
    def test_baseline(self):
        report = evaluate(synthetic_fixture())
        self.assertEqual(report["verdict"], "PASS_FIXTURE_ONLY")
        self.assertFalse(report["project_validated"])
        self.assertFalse(report["release_authorized"])
        self.assertEqual(len(report["checks"]), len(CATALOG))

    def test_every_wrong_observation(self):
        for i, (key, expected) in enumerate(CATALOG.items()):
            for outcome in OUTCOMES - {expected}:
                with self.subTest(check=key, outcome=outcome):
                    rows = synthetic_fixture()
                    rows[i]["observed"] = outcome
                    result = evaluate(rows)
                    self.assertEqual(result["verdict"], "FAIL_FIXTURE")
                    self.assertFalse(result["release_authorized"])
                    self.assertEqual([r["check"] for r in result["checks"]
                                      if r["status"] == "FAIL"], [key])

    def test_bad_batches(self):
        base = synthetic_fixture()
        cases = [None, {}, tuple(base), [], base[:-1], base + [base[0]],
                 base[:-1] + [base[0]]]
        for batch in cases:
            with self.subTest(kind=type(batch).__name__):
                self.assertEqual(evaluate(batch)["verdict"], "HOLD")

    def test_invalid_records(self):
        marker = "UNTRUSTED_SYNTHETIC_MARKER"
        for row in [None, [], {}, {"check": 1, "observed": "deny"},
                    {"check": "auth.anonymous", "observed": True},
                    {"check": "auth.anonymous", "observed": ["deny"]},
                    {"check": marker, "observed": "deny"},
                    {"check": "auth.anonymous", "observed": marker},
                    {"check": "auth.anonymous", "observed": "deny", "url": marker},
                    {"check": "auth.anonymous", "observed": "x" * 1000}]:
            with self.subTest(kind=type(row).__name__):
                result = evaluate([row] + synthetic_fixture()[1:])
                self.assertEqual(result["verdict"], "HOLD")
                self.assertFalse(result["release_authorized"])
                self.assertNotIn(marker, json.dumps(result))

    def test_order_independence(self):
        rows = synthetic_fixture()
        self.assertEqual(evaluate(rows), evaluate(list(reversed(rows))))


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(ContractTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.wasSuccessful():
        raise SystemExit(1)
    print(json.dumps(evaluate(synthetic_fixture()), indent=2, sort_keys=True))
