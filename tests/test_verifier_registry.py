"""独立核验者注册表：根签名、锚点、身份登记、撤销与范围测试。"""
import base64
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from verifier_registry import canonical_json, load_registry
from tests.verifier_test_utils import write_signed_registry, raw_public


class TestVerifierRegistry(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.directory = Path(self.tmp.name)
        self.verifier_key = Ed25519PrivateKey.generate()
        self.material = write_signed_registry(self.directory, self.verifier_key)

    def load(self, now=None):
        return load_registry(
            self.material["root_path"], self.material["registry_path"],
            self.material["anchor_path"], now=now)

    def test_valid_root_signed_registry_and_anchor_load(self):
        verifiers, error, metadata = self.load()
        self.assertIsNone(error)
        self.assertIn("test-verifier", verifiers)
        self.assertEqual(metadata["active_verifier_count"], 1)
        self.assertTrue(verifiers["test-verifier"]["identity_registration_validated_by_registry"])

    def write_independent_registry(self, principal_id="reviewer-person-02",
                                   approved_by_principal_id="admin-person-01"):
        import hashlib
        from verifier_registry import (
            INDEPENDENT_REGISTRY_VERSION, REGISTRY_ID, verifier_key_id,
        )

        now = int(time.time())
        root = self.material["root_private_key"]
        public = raw_public(self.verifier_key)
        key_id = verifier_key_id(public)
        record = {
            "status": "active",
            "roles": ["evidence_verifier"],
            "identity_verification": {
                "method": "organization_directory",
                "record_ref": "INDEPENDENT-IDENTITY-REVIEW-001",
                "approved_by": "offline-root-admin",
                "approved_by_principal_id": approved_by_principal_id,
                "principal_id": principal_id,
                "approved_at": now - 10,
                "independence_status": "independent",
            },
            "evidence_types": ["D"],
            "keys": {
                key_id: {
                    "public_key": base64.b64encode(public).decode("ascii"),
                    "status": "active",
                    "not_before": now - 60,
                    "not_after": now + 86400,
                }
            },
        }
        payload = {
            "registry_version": INDEPENDENT_REGISTRY_VERSION,
            "registry_id": REGISTRY_ID,
            "sequence": 2,
            "issued_at": now - 5,
            "expires_at": now + 86400,
            "verifiers": {"independent-reviewer-role": record},
        }
        registry = {
            **payload,
            "signature": base64.b64encode(root.sign(canonical_json(payload))).decode("ascii"),
        }
        digest = hashlib.sha256(canonical_json(registry)).hexdigest()
        anchor_payload = {
            "registry_id": REGISTRY_ID,
            "sequence": 2,
            "registry_sha256": digest,
            "issued_at": now - 4,
        }
        anchor = {
            **anchor_payload,
            "signature": base64.b64encode(root.sign(canonical_json(anchor_payload))).decode("ascii"),
        }
        self.material["registry_path"].write_text(
            json.dumps(registry), encoding="utf-8"
        )
        self.material["anchor_path"].write_text(
            json.dumps(anchor), encoding="utf-8"
        )
        return key_id

    def test_independent_registry_v3_satisfies_high_risk_review(self):
        from pillars import cognition, decision
        from tests.verifier_test_utils import signed_receipt

        key_id = self.write_independent_registry()
        verifiers, error, metadata = self.load()
        self.assertIsNone(error)
        self.assertEqual(metadata["registry_version"], 3)
        self.assertEqual(metadata["trust_mode"], "independent_verifier")
        self.assertEqual(metadata["independence_status"], "independent")
        verifier = verifiers["independent-reviewer-role"]
        self.assertEqual(verifier["verification_class"], "independent_verifier")
        self.assertEqual(verifier["principal_id"], "reviewer-person-02")

        patches = [
            mock.patch.object(cognition, "TRUSTED_EVIDENCE_KEYS_PATH", self.material["registry_path"]),
            mock.patch.object(cognition, "TRUSTED_EVIDENCE_ROOT_PUBLIC_KEY_PATH", self.material["root_path"]),
            mock.patch.object(cognition, "TRUSTED_EVIDENCE_REGISTRY_ANCHOR_PATH", self.material["anchor_path"]),
        ]
        for patcher in patches:
            patcher.start()
            self.addCleanup(patcher.stop)

        proposition = "high risk claim with independent review"
        evidence = {"type": "D", "source": "independent-review", "reference": "record-002"}
        evidence["verification_receipt"] = signed_receipt(
            evidence, proposition, self.verifier_key,
            "independent-reviewer-role", key_id,
        )
        task = {
            "content": proposition, "source": "test", "action": "delete",
            "evidence": [evidence],
        }
        ok, reason, detail = decision._gate_basis(task, {}, {"delete": "S1"})
        self.assertTrue(ok, reason)
        self.assertTrue(detail["independent_review_satisfied"])
        self.assertEqual(detail["basis_classification"], "independent_verifier")

    def test_independent_registry_rejects_same_approver_and_verifier_principal(self):
        self.write_independent_registry(
            principal_id="same-person", approved_by_principal_id="same-person"
        )
        verifiers, error, _ = self.load()
        self.assertEqual(verifiers, {})
        self.assertEqual(error, "verifier_identity_independence_not_established")

    def test_legacy_unsigned_verifier_json_is_rejected(self):
        self.material["registry_path"].write_text(json.dumps({"verifiers": {
            "attacker": {"public_key": "AA==", "roles": ["evidence_verifier"], "enabled": True}
        }}), encoding="utf-8")
        verifiers, error, _ = self.load()
        self.assertEqual(verifiers, {})
        self.assertEqual(error, "registry_schema_invalid")

    def test_tampered_registry_root_signature_is_rejected(self):
        registry = json.loads(self.material["registry_path"].read_text(encoding="utf-8"))
        registry["sequence"] = 99
        self.material["registry_path"].write_text(json.dumps(registry), encoding="utf-8")
        verifiers, error, _ = self.load()
        self.assertEqual(verifiers, {})
        self.assertEqual(error, "registry_root_signature_invalid")

    def test_replaced_root_public_key_is_rejected(self):
        attacker_root = Ed25519PrivateKey.generate()
        self.material["root_path"].write_text(
            base64.b64encode(raw_public(attacker_root)).decode("ascii"), encoding="ascii")
        verifiers, error, _ = self.load()
        self.assertEqual(verifiers, {})
        self.assertEqual(error, "registry_root_signature_invalid")

    def test_anchor_mismatch_blocks_valid_but_unanchored_new_registry(self):
        old_anchor = self.material["anchor_path"].read_text(encoding="utf-8")
        updated = write_signed_registry(
            self.directory, self.verifier_key,
            root_private_key=self.material["root_private_key"], registry_sequence=2)
        # Revert only the separately pinned anchor: registry is validly root-signed,
        # but it is not the exact registry authorized by the deployment anchor.
        updated["anchor_path"].write_text(old_anchor, encoding="utf-8")
        verifiers, error, _ = self.load()
        self.assertEqual(verifiers, {})
        self.assertEqual(error, "registry_anchor_mismatch")

    def test_expired_registry_is_rejected(self):
        old = int(time.time())
        # Rebuild a validly signed registry whose expiry is already in the past.
        from verifier_registry import REGISTRY_ID
        root = self.material["root_private_key"]
        pub = raw_public(self.verifier_key)
        from verifier_registry import verifier_key_id
        kid = verifier_key_id(pub)
        verifier_record = {
            "status": "active", "roles": ["evidence_verifier"],
            "identity_verification": {"method":"organization_directory", "record_ref":"ID-1", "approved_by":"admin", "approved_at":old-20},
            "evidence_types": ["*"],
            "keys": {kid: {"public_key":base64.b64encode(pub).decode(), "status":"active", "not_before":old-60, "not_after":old+1000}}
        }
        payload = {"registry_version":1,"registry_id":REGISTRY_ID,"sequence":1,
                   "issued_at":old-1000,"expires_at":old-1,"verifiers":{"test-verifier":verifier_record}}
        signed = {**payload,"signature":base64.b64encode(root.sign(canonical_json(payload))).decode()}
        import hashlib
        registry_hash = hashlib.sha256(canonical_json(signed)).hexdigest()
        ap = {"registry_id":REGISTRY_ID,"sequence":1,"registry_sha256":registry_hash,"issued_at":old-10}
        anchor = {**ap,"signature":base64.b64encode(root.sign(canonical_json(ap))).decode()}
        self.material["registry_path"].write_text(json.dumps(signed),encoding="utf-8")
        self.material["anchor_path"].write_text(json.dumps(anchor),encoding="utf-8")
        verifiers,error,_=self.load(now=old)
        self.assertEqual(verifiers,{})
        self.assertEqual(error,"registry_not_current")

    def test_identity_verification_metadata_is_mandatory(self):
        root = self.material["root_private_key"]
        from verifier_registry import REGISTRY_ID, verifier_key_id
        import hashlib
        now=int(time.time()); pub=raw_public(self.verifier_key); kid=verifier_key_id(pub)
        record={"status":"active","roles":["evidence_verifier"],
                "identity_verification":{},"evidence_types":["*"],
                "keys":{kid:{"public_key":base64.b64encode(pub).decode(),"status":"active","not_before":now-60,"not_after":now+1000}}}
        payload={"registry_version":1,"registry_id":REGISTRY_ID,"sequence":1,"issued_at":now-5,
                 "expires_at":now+1000,"verifiers":{"test-verifier":record}}
        signed={**payload,"signature":base64.b64encode(root.sign(canonical_json(payload))).decode()}
        digest=hashlib.sha256(canonical_json(signed)).hexdigest()
        ap={"registry_id":REGISTRY_ID,"sequence":1,"registry_sha256":digest,"issued_at":now-4}
        anchor={**ap,"signature":base64.b64encode(root.sign(canonical_json(ap))).decode()}
        self.material["registry_path"].write_text(json.dumps(signed),encoding="utf-8")
        self.material["anchor_path"].write_text(json.dumps(anchor),encoding="utf-8")
        verifiers,error,_=self.load()
        self.assertEqual(verifiers,{})
        self.assertEqual(error,"verifier_identity_record_invalid")

    def test_revoked_verifier_is_not_loaded_as_active(self):
        write_signed_registry(self.directory,self.verifier_key,
            root_private_key=self.material["root_private_key"],issuer_status="revoked")
        verifiers,error,_=self.load()
        self.assertEqual(verifiers,{})
        self.assertEqual(error,"no_active_evidence_verifiers")

    def test_wrong_role_is_not_loaded_as_active(self):
        write_signed_registry(self.directory,self.verifier_key,
            root_private_key=self.material["root_private_key"],roles=["reader"])
        verifiers,error,_=self.load()
        self.assertEqual(verifiers,{})
        self.assertEqual(error,"no_active_evidence_verifiers")

    def test_evidence_scope_is_enforced_by_cognition(self):
        from pillars import cognition
        from tests.verifier_test_utils import signed_receipt
        write_signed_registry(self.directory,self.verifier_key,
            root_private_key=self.material["root_private_key"],evidence_types=["D"])
        with mock.patch.object(cognition,"TRUSTED_EVIDENCE_KEYS_PATH",self.material["registry_path"]), \
             mock.patch.object(cognition,"TRUSTED_EVIDENCE_ROOT_PUBLIC_KEY_PATH",self.material["root_path"]), \
             mock.patch.object(cognition,"TRUSTED_EVIDENCE_REGISTRY_ANCHOR_PATH",self.material["anchor_path"]):
            proposition="test proposition"
            evidence={"type":"T","source":"source","reference":"ref-1"}
            receipt=signed_receipt(evidence,proposition,self.verifier_key,"test-verifier",self.material["key_id"])
            evidence["verification_receipt"]=receipt
            _,record=cognition.examine({"content":proposition,"source":"test","evidence":[evidence]})
        self.assertFalse(record["basis_sufficient"])
        self.assertEqual(record["evidence_details"][0]["verification_reason"],"issuer_evidence_scope_denied")


    @unittest.skipUnless(__import__("os").name == "posix", "POSIX mode-bit test")
    def test_group_or_world_writable_registry_is_rejected(self):
        self.material["registry_path"].chmod(0o666)
        verifiers, error, _ = self.load()
        self.assertEqual(verifiers, {})
        self.assertEqual(error, "trust_file_group_or_world_writable")

    def test_registry_sequence_and_anchor_cannot_be_mixed(self):
        old_anchor = self.material["anchor_path"].read_text(encoding="utf-8")
        write_signed_registry(self.directory, self.verifier_key,
            root_private_key=self.material["root_private_key"], registry_sequence=2)
        self.material["anchor_path"].write_text(old_anchor, encoding="utf-8")
        verifiers, error, _ = self.load()
        self.assertEqual(verifiers, {})
        self.assertEqual(error, "registry_anchor_mismatch")


    def test_verifier_key_rotation_revokes_old_key_and_accepts_new_key(self):
        import hashlib
        from verifier_registry import REGISTRY_ID, verifier_key_id
        from tests.verifier_test_utils import signed_receipt
        from pillars import cognition

        now = int(time.time())
        root = self.material["root_private_key"]
        old_pub = raw_public(self.verifier_key)
        new_private = Ed25519PrivateKey.generate()
        new_pub = raw_public(new_private)
        old_id = verifier_key_id(old_pub)
        new_id = verifier_key_id(new_pub)
        record = {
            "status": "active",
            "roles": ["evidence_verifier"],
            "identity_verification": {
                "method": "organization_directory", "record_ref": "ROTATION-REVIEW-1",
                "approved_by": "test-root-admin", "approved_at": now - 10,
            },
            "evidence_types": ["D"],
            "keys": {
                old_id: {"public_key": base64.b64encode(old_pub).decode(), "status": "revoked",
                         "not_before": now - 100, "not_after": now + 1000},
                new_id: {"public_key": base64.b64encode(new_pub).decode(), "status": "active",
                         "not_before": now - 10, "not_after": now + 1000},
            },
        }
        payload = {"registry_version": 1, "registry_id": REGISTRY_ID, "sequence": 2,
                   "issued_at": now - 5, "expires_at": now + 1000,
                   "verifiers": {"test-verifier": record}}
        registry = {**payload, "signature": base64.b64encode(root.sign(canonical_json(payload))).decode()}
        digest = hashlib.sha256(canonical_json(registry)).hexdigest()
        anchor_payload = {"registry_id": REGISTRY_ID, "sequence": 2,
                          "registry_sha256": digest, "issued_at": now - 4}
        anchor = {**anchor_payload, "signature": base64.b64encode(root.sign(canonical_json(anchor_payload))).decode()}
        self.material["registry_path"].write_text(json.dumps(registry), encoding="utf-8")
        self.material["anchor_path"].write_text(json.dumps(anchor), encoding="utf-8")

        with mock.patch.object(cognition, "TRUSTED_EVIDENCE_KEYS_PATH", self.material["registry_path"]), \
             mock.patch.object(cognition, "TRUSTED_EVIDENCE_ROOT_PUBLIC_KEY_PATH", self.material["root_path"]), \
             mock.patch.object(cognition, "TRUSTED_EVIDENCE_REGISTRY_ANCHOR_PATH", self.material["anchor_path"]):
            proposition = "rotation claim"
            old_evidence = {"type": "D", "source": "source", "reference": "old-key-evidence"}
            old_evidence["verification_receipt"] = signed_receipt(
                old_evidence, proposition, self.verifier_key, "test-verifier", old_id)
            _, old_record = cognition.examine({"content": proposition, "source": "test", "evidence": [old_evidence]})
            self.assertFalse(old_record["basis_sufficient"])
            self.assertEqual(old_record["evidence_details"][0]["verification_reason"], "issuer_key_revoked_or_retired")

            new_evidence = {"type": "D", "source": "source", "reference": "new-key-evidence"}
            new_evidence["verification_receipt"] = signed_receipt(
                new_evidence, proposition, new_private, "test-verifier", new_id)
            _, new_record = cognition.examine({"content": proposition, "source": "test", "evidence": [new_evidence]})
            self.assertTrue(new_record["basis_sufficient"])
            self.assertEqual(new_record["evidence_details"][0]["status"], "verified")

    def test_symlinked_root_key_is_rejected(self):
        link=self.directory/"root-link.pub"
        link.symlink_to(self.material["root_path"])
        verifiers,error,_=load_registry(link,self.material["registry_path"],self.material["anchor_path"])
        self.assertEqual(verifiers,{})
        self.assertEqual(error,"trust_file_not_regular")


if __name__ == "__main__":
    unittest.main(verbosity=2)
