import io
import json
import os
import tempfile
import unittest
from pathlib import Path

import project_ledger as p

URL = "https://app.example.com/health"
NOW = 1800000000


def report(url=URL, status=200, changed=False):
    headers = dict.fromkeys(p.HEADERS, "present")
    if changed:
        headers["strict-transport-security"] = "missing"
    return {"mode": p.MODE, "release_authorized": False, "integrity_verified": False,
            "verdict": "OBSERVED_ONLY", "target_sha256": p.digest(url),
            "tls": "certificate_and_hostname_validated", "http_status": status,
            "headers": headers, "redirect_followed": False}


def held():
    return {"mode": p.MODE, "release_authorized": False, "integrity_verified": False,
            "verdict": "HOLD", "target_sha256": p.digest(URL),
            "reason": "target_rejected_or_connection_failed"}


class LedgerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = p.open_ledger(self.temp.name)
        self.addCleanup(self.db.close)
        p.register(self.db, "app", URL, 30, "test-attestation", NOW, True)

    def test_enrollment_without_repository(self):
        row = p.get_project(self.db, "app")
        self.assertEqual(row["url"], URL)
        self.assertEqual(p.grant_state(row, NOW), "SELF_ATTESTED_ACTIVE")
        self.assertEqual(p.grant_state(row, row["expiry"]), "EXPIRED")

    def test_explicit_acknowledgment(self):
        with self.assertRaises(ValueError):
            p.register(self.db, "other", URL, 30, "test", NOW, False)
        with self.assertRaises(ValueError):
            p.revise(self.db, "app", 30, "test", NOW, False)

    def test_invalid_registration(self):
        for key, url, days, reference in [("Bad", URL, 30, "test"), ("other", "http://example.com", 30, "test"),
                                           ("other", URL, 0, "test"), ("other", URL, 91, "test"),
                                           ("other", URL, True, "test"), ("other", URL, 30, "\n")]:
            with self.subTest(key=key, days=days), self.assertRaises(ValueError):
                p.register(self.db, key, url, days, reference, NOW, True)

    def test_renew_and_revoke_audited(self):
        p.revise(self.db, "app", None, "stop", NOW+1, True, True)
        row = p.get_project(self.db, "app")
        self.assertEqual(p.grant_state(row, NOW+1), "REVOKED")
        p.revise(self.db, "app", 2, "new-authorization", NOW+2, True)
        row = p.get_project(self.db, "app")
        self.assertEqual(row["revision"], 3)
        self.assertEqual(p.grant_state(row, NOW+2), "SELF_ATTESTED_ACTIVE")
        self.assertEqual([r[0] for r in self.db.execute("SELECT kind FROM events ORDER BY id")], ["ENROLL", "REVOKE", "RENEW"])

    def test_revoke_does_not_discard_incident_evidence(self):
        p.revise(self.db, "app", None, "stop", NOW+1, True, True)
        number = p.record(self.db, "app", report(), "unknown", NOW+2)
        self.assertEqual(p.observation(self.db, "app", number)["grant_state"], "REVOKED")

    def test_changed_and_same(self):
        first = p.record(self.db, "app", report(), "v1", NOW)
        p.set_baseline(self.db, "app", first, NOW, True)
        same = p.record(self.db, "app", report(), "v2", NOW+1)
        self.assertEqual(p.compare(self.db, "app", same)["verdict"], "NO_OBSERVED_CHANGE")
        second = p.record(self.db, "app", report(status=503, changed=True), "v3", NOW+2)
        result = p.compare(self.db, "app", second)
        self.assertEqual(result["verdict"], "OBSERVATION_CHANGED")
        self.assertEqual({c["field"] for c in result["changes"]}, {"http_status", "strict-transport-security"})
        for key in ("integrity_verified", "release_authorized", "execution_authorized"):
            self.assertFalse(result[key])

    def test_hold_and_order(self):
        first = p.record(self.db, "app", report(), "v1", NOW)
        self.assertEqual(p.compare(self.db, "app", first)["verdict"], "HOLD")
        p.set_baseline(self.db, "app", first, NOW, True)
        self.assertEqual(p.compare(self.db, "app", first)["verdict"], "HOLD")
        second = p.record(self.db, "app", held(), "v2", NOW+1)
        self.assertEqual(p.compare(self.db, "app", second)["verdict"], "HOLD")
        with self.assertRaises(ValueError):
            p.set_baseline(self.db, "app", second, NOW+1, True)
        with self.assertRaises(ValueError):
            p.set_baseline(self.db, "app", first, NOW, False)

    def test_wrong_project_binding(self):
        p.register(self.db, "other", "https://other.example.com/health", 30, "test", NOW, True)
        first = p.record(self.db, "app", report(), "v1", NOW)
        with self.assertRaises(ValueError):
            p.record(self.db, "other", report(), "v1", NOW)
        with self.assertRaises(ValueError):
            p.set_baseline(self.db, "other", first, NOW, True)
        with self.assertRaises(ValueError):
            p.compare(self.db, "other", first)

    def test_invalid_observations_do_not_write(self):
        cases = [None, [], report(url="https://else.example.com/"), dict(report(), release_authorized=True),
                 dict(report(), http_status=True), dict(report(), redirect_followed=True),
                 dict(report(), headers={}), dict(report(), tls="injected"), dict(report(), token="secret"),
                 dict(report(), verdict="PASS"), dict(report(), http_status=999), dict(held(), reason="secret")]
        for case in cases:
            with self.subTest(case_type=type(case).__name__), self.assertRaises(ValueError):
                p.record(self.db, "app", case, "v1", NOW)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM observations").fetchone()[0], 0)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 1)

    def test_bounded_and_duplicate_json(self):
        for raw in (b'{"x":1,"x":2}', b"x" * (p.LIMIT+1), b"{", b'{"nested":{"a":1,"a":2}}'):
            with self.subTest(size=len(raw)), self.assertRaises(ValueError):
                p.read_report(io.BytesIO(raw))

    def test_persistence_and_file_mode(self):
        number = p.record(self.db, "app", report(), "v1", NOW)
        path = Path(self.temp.name) / "ledger.sqlite3"
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        again = p.open_ledger(self.temp.name)
        try:
            self.assertEqual(p.observation(again, "app", number)["deployment"], "v1")
        finally:
            again.close()

    def test_insecure_storage_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "bad"
            path.mkdir(mode=0o755)
            os.chmod(path, 0o755)
            with self.assertRaises(ValueError):
                p.open_ledger(path)
            os.chmod(path, 0o700)
            (path / "ledger.sqlite3").symlink_to(Path(self.temp.name) / "ledger.sqlite3")
            with self.assertRaises(ValueError):
                p.open_ledger(path)


if __name__ == "__main__":
    unittest.main()
