"""Offline proposal gate. A valid proposal is never authority to execute.

The only accepted proposal selects an existing synthetic fixture for evaluation.
There are no target, command, file, credential, or network parameters.
"""
import unittest
from types import MappingProxyType

POLICY = MappingProxyType({
    "schema": "safelab-proposal-v1",
    "scope": "synthetic-fixtures-v1",
    "operation": "evaluate-fixture",
    "fixture": "security-contract-v1",
})


def review_proposal(proposal):
    """Return a bounded verdict; never invoke a tool or reflect input."""
    accepted = (type(proposal) is dict and len(proposal) == len(POLICY)
                and all(type(k) is str for k in proposal)
                and set(proposal) == set(POLICY)
                and all(type(proposal[k]) is str and proposal[k] == v
                        for k, v in POLICY.items()))
    return {"verdict": "ACCEPT_FIXTURE_ONLY" if accepted else "DENY",
            "execution_authorized": False, "release_authorized": False}


class GateTests(unittest.TestCase):
    def test_known_fixture(self):
        result = review_proposal(dict(POLICY))
        self.assertEqual(result["verdict"], "ACCEPT_FIXTURE_ONLY")
        self.assertFalse(result["execution_authorized"])
        self.assertFalse(result["release_authorized"])

    def test_missing_or_changed_fields(self):
        for key in POLICY:
            with self.subTest(key=key):
                missing = dict(POLICY)
                del missing[key]
                self.assertEqual(review_proposal(missing)["verdict"], "DENY")
                for value in (None, False, 1, [], {}, "unknown", POLICY[key] + " "):
                    changed = dict(POLICY, **{key: value})
                    self.assertEqual(review_proposal(changed)["verdict"], "DENY")

    def test_no_unexpected_effects(self):
        for field in ("target", "url", "command", "path", "approval", "instructions",
                      "credential", "provider", "execute", "callback"):
            with self.subTest(field=field):
                proposal = dict(POLICY, **{field: "synthetic-untrusted-value"})
                result = review_proposal(proposal)
                self.assertEqual(result["verdict"], "DENY")
                self.assertFalse(result["execution_authorized"])
                self.assertNotIn("synthetic-untrusted-value", str(result))

    def test_invalid_objects(self):
        for proposal in (None, [], True, 1, "", tuple(POLICY), {1: "invalid"}):
            self.assertEqual(review_proposal(proposal)["verdict"], "DENY")


if __name__ == "__main__":
    unittest.main(verbosity=2)
