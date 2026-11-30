"""NMB-01-Cognition-0.1 strict evidence-verification regression tests."""
import base64
import json
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pillars import cognition, decision
from versioning import GovernanceStore
from tests.verifier_test_utils import write_signed_registry, signed_receipt


class TestStrictCognitionEvidence(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.trust_dir = Path(self.tmp.name)
        self.trust_path = self.trust_dir / "trusted_evidence_registry.json"
        self.private_key = Ed25519PrivateKey.generate()
        self.trust_material = write_signed_registry(
            self.trust_dir, self.private_key, issuer="trusted-test-verifier")
        self._patches = [
            mock.patch.object(cognition, "TRUSTED_EVIDENCE_KEYS_PATH", self.trust_path),
            mock.patch.object(cognition, "TRUSTED_EVIDENCE_ROOT_PUBLIC_KEY_PATH", self.trust_material["root_path"]),
            mock.patch.object(cognition, "TRUSTED_EVIDENCE_REGISTRY_ANCHOR_PATH", self.trust_material["anchor_path"]),
        ]
        for patcher in self._patches:
            patcher.start()
            self.addCleanup(patcher.stop)
        self.key_id = self.trust_material["key_id"]

    def write_trust_store(self, enabled=True, roles=None):
        write_signed_registry(
            self.trust_dir, self.private_key, issuer="trusted-test-verifier",
            root_private_key=self.trust_material["root_private_key"],
            issuer_status="active" if enabled else "suspended",
            roles=roles if roles is not None else ["evidence_verifier"])
        self.key_id = self.trust_material["key_id"]

    def signed_evidence(self, proposition="待核验主张", **overrides):
        evidence = {
            "type": "D", "source": "independent_registry",
            "subject": "asset-1", "predicate": "status", "value": "active",
        }
        evidence.update(overrides)
        evidence["verification_receipt"] = signed_receipt(
            evidence, proposition, self.private_key, "trusted-test-verifier", self.key_id)
        return evidence

    def examine(self, content="待核验主张", evidence=None):
        return cognition.examine({"source": "test", "content": content,
                                  "evidence": evidence or []})

    def test_claim_only_is_never_sufficient(self):
        verdict, record = self.examine(evidence=[])
        self.assertEqual(verdict, "insufficient_evidence")
        self.assertFalse(record["basis_sufficient"])
        self.assertTrue(record["doubt"])
        self.assertEqual(record["claim_status"], "registered_unverified")

    def test_missing_trust_store_fails_closed(self):
        self.trust_path.unlink()
        _, record = self.examine(evidence=[{"type": "D"}])
        self.assertFalse(record["basis_sufficient"])
        self.assertFalse(record["verification_authority_available"])

    def test_caller_self_attestation_is_ignored(self):
        _, record = self.examine(evidence=[{
            "type": "D", "source": "claimed-source", "reference": "ref-1",
            "verified": True, "verification_status": "verified"
        }])
        self.assertFalse(record["basis_sufficient"])
        self.assertEqual(record["evidence_statuses"], ["unverified"])
        self.assertEqual(record["self_attested_count_ignored"], 1)

    def test_valid_signed_receipt_for_exact_claim_and_evidence_passes(self):
        evidence = self.signed_evidence()
        verdict, record = self.examine(evidence=[evidence])
        self.assertEqual(verdict, "verified_basis")
        self.assertTrue(record["basis_sufficient"])
        self.assertEqual(record["verified_evidence_count"], 1)
        self.assertEqual(record["evidence_statuses"], ["verified"])

    def test_receipt_cannot_be_reused_for_changed_claim(self):
        evidence = self.signed_evidence("待核验主张")
        _, record = self.examine(content="被替换的主张", evidence=[evidence])
        self.assertFalse(record["basis_sufficient"])
        self.assertEqual(record["evidence_details"][0]["verification_reason"],
                         "claim_digest_mismatch")

    def test_receipt_cannot_be_reused_after_evidence_mutation(self):
        evidence = self.signed_evidence()
        evidence["value"] = "inactive"
        _, record = self.examine(evidence=[evidence])
        self.assertFalse(record["basis_sufficient"])
        self.assertEqual(record["evidence_details"][0]["verification_reason"],
                         "evidence_digest_mismatch")

    def test_invalid_signature_is_rejected(self):
        evidence = self.signed_evidence()
        evidence["verification_receipt"]["signature"] = base64.b64encode(b"x" * 64).decode()
        _, record = self.examine(evidence=[evidence])
        self.assertFalse(record["basis_sufficient"])
        self.assertEqual(record["evidence_details"][0]["verification_reason"],
                         "receipt_signature_invalid")

    def test_expired_receipt_is_rejected(self):
        evidence = self.signed_evidence()
        receipt = evidence["verification_receipt"]
        receipt["expires_at"] = int(time.time()) - 1
        payload = {k: v for k, v in receipt.items() if k != "signature"}
        receipt["signature"] = base64.b64encode(
            self.private_key.sign(cognition.canonical_json(payload))).decode()
        _, record = self.examine(evidence=[evidence])
        self.assertFalse(record["basis_sufficient"])
        self.assertEqual(record["evidence_details"][0]["verification_reason"],
                         "receipt_not_current")


    def test_malformed_receipt_key_id_is_rejected_without_crash(self):
        evidence = self.signed_evidence()
        evidence["verification_receipt"]["key_id"] = ["not", "a", "string"]
        _, record = self.examine(evidence=[evidence])
        self.assertFalse(record["basis_sufficient"])
        self.assertEqual(record["evidence_details"][0]["verification_reason"],
                         "receipt_key_id_invalid")

    def test_unknown_issuer_is_rejected(self):
        evidence = self.signed_evidence()
        receipt = evidence["verification_receipt"]
        receipt["issuer"] = "attacker"
        payload = {k: v for k, v in receipt.items() if k != "signature"}
        receipt["signature"] = base64.b64encode(
            self.private_key.sign(cognition.canonical_json(payload))).decode()
        _, record = self.examine(evidence=[evidence])
        self.assertFalse(record["basis_sufficient"])
        self.assertEqual(record["evidence_details"][0]["verification_reason"],
                         "issuer_not_trusted")

    def test_unverified_extra_evidence_prevents_strict_pass(self):
        evidence = self.signed_evidence()
        _, record = self.examine(evidence=[evidence, {
            "type": "T", "source": "unverified-source", "reference": "ref-2"
        }])
        self.assertFalse(record["basis_sufficient"])
        self.assertEqual(record["evidence_statuses"], ["verified", "unverified"])

    def test_malformed_evidence_is_recorded_without_crash(self):
        _, record = self.examine(evidence=["not-an-object", {
            "type": "D", "source": "test-source", "reference": "ref-3"
        }])
        self.assertEqual(record["invalid_evidence_count"], 1)
        self.assertEqual(record["evidence_count"], 1)
        self.assertFalse(record["basis_sufficient"])

    def test_structured_conflict_blocks_even_if_each_receipt_valid(self):
        first = self.signed_evidence(value="active")
        second = self.signed_evidence(value="inactive")
        _, record = self.examine(evidence=[first, second])
        self.assertEqual(record["verified_evidence_count"], 2)
        self.assertEqual(len(record["conflicts"]), 1)
        self.assertFalse(record["basis_sufficient"])
        self.assertTrue(record["doubt"])

    def test_caller_supplied_status_does_not_change_evidence_digest_or_trust(self):
        evidence = self.signed_evidence()
        evidence["verified"] = True
        evidence["verification_status"] = "verified"
        _, record = self.examine(evidence=[evidence])
        self.assertTrue(record["basis_sufficient"])
        self.assertEqual(record["self_attested_count_ignored"], 1)
        self.assertEqual(record["evidence_statuses"], ["verified"])

    def test_six_mechanism_basis_gate_blocks_unverified_claim(self):
        _, record = self.examine(evidence=[])
        with tempfile.TemporaryDirectory() as temp:
            conn = sqlite3.connect(":memory:")
            try:
                gov = GovernanceStore(conn, str(Path(temp) / "governance.json"))
                allowed, gates = decision.review({"action": "query"}, record, gov)
                basis = next(g for g in gates if g["gate"] == "依据")
                self.assertFalse(basis["passed"])
                self.assertFalse(allowed)
            finally:
                conn.close()

    def test_registered_issuer_without_independence_proof_is_blocked_for_high_risk(self):
        evidence = self.signed_evidence()
        task = {"content": "待核验主张", "source": "test", "action": "delete", "evidence": [evidence]}
        ok, reason, detail = decision._gate_basis(task, {}, {"delete": "S1"})
        self.assertFalse(ok)
        self.assertFalse(detail["independent_review_satisfied"])
        self.assertTrue(detail["single_operator_high_risk_block"])

    def test_evidence_without_source_or_locator_is_invalid(self):
        _, record = self.examine(evidence=[{"type": "D"}])
        self.assertEqual(record["invalid_evidence_count"], 1)
        self.assertEqual(record["invalid_evidence"][0]["reason"],
                         "evidence_source_missing_or_invalid")
        self.assertFalse(record["basis_sufficient"])

    def test_decision_gate_recomputes_and_rejects_fabricated_cognition_record(self):
        task = {"action": "query", "content": "未经核验的主张", "evidence": []}
        with tempfile.TemporaryDirectory() as temp:
            conn = sqlite3.connect(":memory:")
            try:
                gov = GovernanceStore(conn, str(Path(temp) / "governance.json"))
                allowed, gates = decision.review(
                    task, {"basis_sufficient": True, "doubt": False}, gov)
                basis = next(g for g in gates if g["gate"] == "依据")
                self.assertFalse(basis["passed"])
                self.assertFalse(allowed)
            finally:
                conn.close()

    def test_missing_source_is_unknown(self):
        _, record = cognition.examine({"content": "待核验主张"})
        self.assertEqual(record["source"], "unknown")


if __name__ == "__main__":
    unittest.main(verbosity=2)
