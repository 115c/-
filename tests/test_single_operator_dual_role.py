"""单人双角色信任模式：明确自核验等级，不伪装独立复核。"""
import base64
import hashlib
import json
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from verifier_registry import (
    REGISTRY_ID, SINGLE_OPERATOR_REGISTRY_VERSION, canonical_json,
    load_registry, verifier_key_id,
)
from tests.verifier_test_utils import raw_public, signed_receipt
from pillars import cognition, decision


class SingleOperatorFixture:
    def __init__(self, directory: Path):
        self.directory = directory
        self.root_key = Ed25519PrivateKey.generate()
        self.verifier_key = Ed25519PrivateKey.generate()
        self.root_public = raw_public(self.root_key)
        self.verifier_public = raw_public(self.verifier_key)
        self.key_id = verifier_key_id(self.verifier_public)
        self.root_path = directory / "trust_root.pub"
        self.registry_path = directory / "registry.json"
        self.anchor_path = directory / "anchor.json"
        self.root_path.write_text(base64.b64encode(self.root_public).decode(), encoding="ascii")

    def write(self, *, root_role="root-admin-role", verifier_role="evidence-verifier-role",
              principal="operator-principal-001", verifier_principal=None,
              independence="not_independent_self_review",
              verifier_public=None):
        now = int(time.time())
        pub = verifier_public if verifier_public is not None else self.verifier_public
        key_id = verifier_key_id(pub)
        root_admin = {
            "role_id": root_role,
            "principal_id": verifier_principal if verifier_principal is not None else principal,
            "identity_assurance": "self_declared",
        }
        identity = {
            "method": "self_attested_single_operator",
            "record_ref": "SELF-DECLARATION-TEST-001",
            "approved_by": root_role,
            "approved_at": now - 5,
            "principal_id": principal,
            "root_admin_role_id": root_role,
            "verifier_role_id": verifier_role,
            "independence_status": independence,
        }
        record = {
            "status": "active",
            "roles": ["evidence_verifier"],
            "trust_mode": "single_operator_dual_role",
            "identity_verification": identity,
            "evidence_types": ["D", "T", "L", "R"],
            "keys": {
                key_id: {
                    "public_key": base64.b64encode(pub).decode(),
                    "status": "active",
                    "not_before": now - 60,
                    "not_after": now + 86400,
                }
            },
        }
        payload = {
            "registry_version": SINGLE_OPERATOR_REGISTRY_VERSION,
            "registry_id": REGISTRY_ID,
            "sequence": 1,
            "issued_at": now - 4,
            "expires_at": now + 86400,
            "root_admin": root_admin,
            "verifiers": {verifier_role: record},
        }
        registry = {
            **payload,
            "signature": base64.b64encode(self.root_key.sign(canonical_json(payload))).decode(),
        }
        digest = hashlib.sha256(canonical_json(registry)).hexdigest()
        anchor_payload = {
            "registry_id": REGISTRY_ID,
            "sequence": 1,
            "registry_sha256": digest,
            "issued_at": now - 3,
        }
        anchor = {
            **anchor_payload,
            "signature": base64.b64encode(self.root_key.sign(canonical_json(anchor_payload))).decode(),
        }
        self.registry_path.write_text(json.dumps(registry), encoding="utf-8")
        self.anchor_path.write_text(json.dumps(anchor), encoding="utf-8")
        self.verifier_role = verifier_role
        self.key_id = key_id
        return registry


class TestSingleOperatorDualRole(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.fixture = SingleOperatorFixture(self.directory)
        self.registry = self.fixture.write()

    def load(self):
        return load_registry(
            self.fixture.root_path, self.fixture.registry_path, self.fixture.anchor_path
        )

    def patch_cognition_trust(self):
        patches = [
            mock.patch.object(cognition, "TRUSTED_EVIDENCE_KEYS_PATH", self.fixture.registry_path),
            mock.patch.object(cognition, "TRUSTED_EVIDENCE_ROOT_PUBLIC_KEY_PATH", self.fixture.root_path),
            mock.patch.object(cognition, "TRUSTED_EVIDENCE_REGISTRY_ANCHOR_PATH", self.fixture.anchor_path),
        ]
        for patcher in patches:
            patcher.start()
            self.addCleanup(patcher.stop)

    def signed_evidence(self):
        evidence = {"type": "D", "source": "local-source", "reference": "record-001"}
        evidence["verification_receipt"] = signed_receipt(
            evidence, "single operator test claim", self.fixture.verifier_key,
            self.fixture.verifier_role, self.fixture.key_id,
        )
        return evidence

    def test_registry_loads_as_single_operator_not_independent(self):
        verifiers, error, metadata = self.load()
        self.assertIsNone(error)
        self.assertEqual(metadata["trust_mode"], "single_operator_dual_role")
        self.assertEqual(metadata["independence_status"], "not_independent_self_review")
        record = verifiers[self.fixture.verifier_role]
        self.assertEqual(record["verification_class"], "single_operator_self_review")
        self.assertEqual(record["principal_id"], "operator-principal-001")

    def test_same_role_id_is_rejected(self):
        self.fixture.write(root_role="same-role", verifier_role="same-role")
        verifiers, error, _ = self.load()
        self.assertEqual(verifiers, {})
        self.assertEqual(error, "single_operator_role_binding_invalid")

    def test_different_principal_claim_is_rejected(self):
        self.fixture.write(verifier_principal="other-principal")
        verifiers, error, _ = self.load()
        self.assertEqual(verifiers, {})
        self.assertEqual(error, "single_operator_role_binding_invalid")

    def test_self_review_cannot_be_marked_independent(self):
        self.fixture.write(independence="independent")
        verifiers, error, _ = self.load()
        self.assertEqual(verifiers, {})
        self.assertEqual(error, "single_operator_role_binding_invalid")

    def test_root_and_verifier_key_must_be_distinct(self):
        self.fixture.write(verifier_public=self.fixture.root_public)
        verifiers, error, _ = self.load()
        self.assertEqual(verifiers, {})
        self.assertEqual(error, "root_and_verifier_keys_must_be_distinct")

    def test_valid_receipt_is_labelled_self_review_not_independent(self):
        self.patch_cognition_trust()
        verdict, record = cognition.examine({
            "content": "single operator test claim",
            "source": "test",
            "evidence": [self.signed_evidence()],
        })
        self.assertEqual(verdict, "self_reviewed_basis")
        self.assertTrue(record["basis_sufficient"])
        self.assertEqual(record["evidence_statuses"], ["verified_self_review"])
        self.assertEqual(record["basis_classification"], "single_operator_self_review")
        self.assertFalse(record["independent_review_satisfied"])
        self.assertEqual(record["independently_verified_evidence_count"], 0)

    def test_single_operator_review_is_allowed_only_for_low_risk_gate(self):
        self.patch_cognition_trust()
        task = {
            "content": "single operator test claim", "source": "test", "action": "query",
            "evidence": [self.signed_evidence()],
        }
        low_ok, low_reason, low_detail = decision._gate_basis(task, {}, {"query": "S4"})
        high_ok, high_reason, high_detail = decision._gate_basis(task, {}, {"query": "S2"})
        self.assertTrue(low_ok)
        self.assertIn("单人自核验", low_reason)
        self.assertFalse(low_detail["independent_review_satisfied"])
        medium_ok, medium_reason, medium_detail = decision._gate_basis(
            task, {}, {"query": "S3"})
        self.assertTrue(medium_ok)
        self.assertIn("单人自核验", medium_reason)
        self.assertFalse(medium_detail["independent_review_satisfied"])
        self.assertFalse(high_ok)
        self.assertTrue(high_detail["single_operator_high_risk_block"])
        self.assertIn("独立复核", high_reason)

    def test_unknown_risk_defaults_to_high_risk_and_blocks_self_review(self):
        self.patch_cognition_trust()
        task = {
            "content": "single operator test claim", "source": "test", "action": "unknown",
            "evidence": [self.signed_evidence()],
        }
        ok, reason, detail = decision._gate_basis(task, {}, {})
        self.assertFalse(ok)
        self.assertEqual(detail["risk"], "S1")

    def test_s1_risk_blocks_single_operator_self_review(self):
        self.patch_cognition_trust()
        task = {
            "content": "single operator test claim", "source": "test", "action": "delete",
            "evidence": [self.signed_evidence()],
        }
        ok, reason, detail = decision._gate_basis(task, {}, {"delete": "S1"})
        self.assertFalse(ok)
        self.assertTrue(detail["single_operator_high_risk_block"])
        self.assertIn("独立复核证明", reason)

    def test_single_operator_cannot_claim_independent_review(self):
        self.patch_cognition_trust()
        _, record = cognition.examine({
            "content": "single operator test claim", "source": "test",
            "evidence": [self.signed_evidence()],
        })
        self.assertFalse(record["independent_review_satisfied"])
        self.assertEqual(record["independently_verified_evidence_count"], 0)

    def test_registry_root_signature_is_required_for_self_declared_mode(self):
        registry = json.loads(self.fixture.registry_path.read_text(encoding="utf-8"))
        registry["root_admin"]["principal_id"] = "attacker"
        self.fixture.registry_path.write_text(json.dumps(registry), encoding="utf-8")
        verifiers, error, _ = self.load()
        self.assertEqual(verifiers, {})
        self.assertEqual(error, "registry_root_signature_invalid")


if __name__ == "__main__":
    unittest.main(verbosity=2)
