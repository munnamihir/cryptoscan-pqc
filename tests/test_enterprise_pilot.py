"""End-to-end synthetic assurance pilot (real CLI subprocesses, no real data)."""
import unittest

from scripts.run_enterprise_pilot import run_pilot


class EnterprisePilotTests(unittest.TestCase):
    def test_synthetic_signed_assurance_and_negative_checks(self):
        outcome = run_pilot()
        self.assertEqual(outcome["status"], "passed")
        self.assertTrue(outcome["syntheticDataOnly"])
        self.assertTrue(outcome["ephemeralInMemorySigningKeys"])
        self.assertEqual(outcome["signedReviewsVerified"], 3)
        self.assertEqual(outcome["artifactDigestsVerified"], 5)
        self.assertTrue(outcome["auditHeadValidated"])
        self.assertTrue(outcome["schemaValidated"])
        self.assertEqual(outcome["negativeChecksPassed"], 8)
        self.assertTrue(all(outcome["negativeChecks"].values()))
        self.assertFalse(outcome["realIndependentKeyCustodyVerified"])
        self.assertFalse(outcome["auditHeadPersistedExternally"])
        self.assertTrue(outcome["sourceUnchanged"])
        self.assertFalse(outcome["migrationReady"])
        self.assertEqual(outcome["migrationAuthorization"], "blocked")
        self.assertFalse(outcome["productionActionsAllowed"])
        self.assertFalse(outcome["customerDataAccessed"])
        self.assertFalse(outcome["productionSystemsTouched"])


if __name__ == "__main__":
    unittest.main()
