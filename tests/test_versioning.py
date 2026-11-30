"""演化闭环单元测试：签名身份、一次性授权与状态边界。"""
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
from authorization import canonical_json
import versioning
from versioning import EVOLUTION_ACTOR, GovernanceError, GovernanceStore, baseline_config

NEW_THRESHOLDS = {"thresholds": {"ece_max": 0.08, "abstain_rate_max": 0.20}}


class TestVersioning(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        d = Path(self._tmp.name)
        self.conn = sqlite3.connect(str(d / "gov.sqlite"))
        self.addCleanup(self.conn.close)
        self.config_path = str(d / "governance_config.json")

        self.authorizer_key = Ed25519PrivateKey.generate()
        self.verifier_key = Ed25519PrivateKey.generate()
        trust = {
            "principals": {
                "operator-key-01": {
                    "public_key": base64.b64encode(
                        self.authorizer_key.public_key().public_bytes(
                            serialization.Encoding.Raw,
                            serialization.PublicFormat.Raw)).decode(),
                    "roles": ["authorizer"],
                },
                "reviewer-key-01": {
                    "public_key": base64.b64encode(
                        self.verifier_key.public_key().public_bytes(
                            serialization.Encoding.Raw,
                            serialization.PublicFormat.Raw)).decode(),
                    "roles": ["verifier"],
                },
            }
        }
        self.trust_path = d / "trusted_keys.json"
        self.trust_path.write_text(json.dumps(trust), encoding="utf-8")
        self._trust_patch = mock.patch.object(versioning, "TRUST_STORE_PATH", self.trust_path)
        self._trust_patch.start()
        self.addCleanup(self._trust_patch.stop)
        self.gov = GovernanceStore(self.conn, self.config_path)

    def token(self, role, action, subject, principal=None, key=None, nonce=None):
        if role == "authorizer":
            principal = principal or "operator-key-01"
            key = key or self.authorizer_key
        else:
            principal = principal or "reviewer-key-01"
            key = key or self.verifier_key
        now = int(time.time())
        payload = {
            "principal": principal, "role": role, "action": action,
            "subject": str(subject), "issued_at": now, "expires_at": now + 120,
            "nonce": nonce or ("n" + __import__("secrets").token_hex(16)),
        }
        signature = base64.b64encode(key.sign(canonical_json(payload))).decode()
        return {"payload": payload, "signature": signature}

    def verify(self, proposal="P1", passed=True):
        return self.gov.verify(
            proposal, self.token("verifier", "verify", proposal), passed,
            "独立验证记录")

    def approve(self, proposal="P1"):
        return self.gov.approve(proposal, self.token("authorizer", "approve", proposal))

    def test_baseline_sealed_at_v1(self):
        self.assertEqual(self.gov.current_version(), 1)
        self.assertEqual(self.gov.current_config(), baseline_config())
        self.assertTrue(Path(self.config_path).exists())

    def test_proposal_does_not_change_config(self):
        self.gov.propose("P1", NEW_THRESHOLDS, "收紧ECE")
        self.assertEqual(self.gov.current_version(), 1)
        self.assertEqual(self.gov.current_config()["thresholds"]["ece_max"], 0.10)

    def test_protected_keys_cannot_be_changed(self):
        with self.assertRaises(GovernanceError):
            self.gov.propose("Pbad", {"authorizers": {"x"}}, "试图改授权者")
        with self.assertRaises(GovernanceError):
            self.gov.propose("Pbad2", {"objectives": {}}, "试图改目标")

    def test_duplicate_proposal_rejected(self):
        self.gov.propose("P1", NEW_THRESHOLDS, "x")
        with self.assertRaises(GovernanceError):
            self.gov.propose("P1", NEW_THRESHOLDS, "重复")

    def test_plain_string_verifier_is_rejected(self):
        self.gov.propose("P1", NEW_THRESHOLDS, "x")
        with self.assertRaises(GovernanceError):
            self.gov.verify("P1", "independent_reviewer", True)

    def test_forged_signature_is_rejected(self):
        self.gov.propose("P1", NEW_THRESHOLDS, "x")
        token = self.token("verifier", "verify", "P1")
        token["payload"]["principal"] = "operator-key-01"
        with self.assertRaises(GovernanceError):
            self.gov.verify("P1", token, True)

    def test_wrong_role_token_is_rejected(self):
        self.gov.propose("P1", NEW_THRESHOLDS, "x")
        token = self.token("verifier", "verify", "P1")
        with self.assertRaises(GovernanceError):
            self.gov.approve("P1", token)

    def test_expired_token_is_rejected(self):
        self.gov.propose("P1", NEW_THRESHOLDS, "x")
        token = self.token("verifier", "verify", "P1")
        token["payload"]["expires_at"] = int(time.time()) - 1
        # 修改 payload 后签名也不匹配；无论哪一层都必须拒绝。
        with self.assertRaises(GovernanceError):
            self.gov.verify("P1", token, True)

    def test_replay_token_is_rejected(self):
        self.gov.propose("P1", NEW_THRESHOLDS, "x")
        token = self.token("verifier", "verify", "P1")
        self.gov.verify("P1", token, True)
        self.gov.propose("P2", NEW_THRESHOLDS, "x")
        with self.assertRaises(GovernanceError):
            self.gov.verify("P2", token, True)

    def test_failed_verification_blocks_approval(self):
        self.gov.propose("P1", NEW_THRESHOLDS, "x")
        self.verify("P1", passed=False)
        with self.assertRaises(GovernanceError):
            self.approve("P1")

    def test_cannot_approve_without_verification(self):
        self.gov.propose("P1", NEW_THRESHOLDS, "x")
        with self.assertRaises(GovernanceError):
            self.approve("P1")

    def test_only_authorizer_can_approve(self):
        self.gov.propose("P1", NEW_THRESHOLDS, "x")
        self.verify()
        with self.assertRaises(GovernanceError):
            self.gov.approve("P1", EVOLUTION_ACTOR)
        with self.assertRaises(GovernanceError):
            self.gov.approve("P1", self.token("verifier", "verify", "P1"))

    def test_verifier_cannot_approve_own_proposal(self):
        self.gov.propose("P1", NEW_THRESHOLDS, "身份隔离")
        self.verify("P1")

        # The verifier key is deliberately granted the authorizer role to
        # prove that role overlap cannot bypass principal separation.
        trust = json.loads(self.trust_path.read_text(encoding="utf-8"))
        trust["principals"]["reviewer-key-01"]["roles"].append("authorizer")
        self.trust_path.write_text(json.dumps(trust), encoding="utf-8")
        same_principal_token = self.token(
            "authorizer", "approve", "P1",
            principal="reviewer-key-01", key=self.verifier_key,
        )
        with self.assertRaisesRegex(GovernanceError, "不同的授权主体"):
            self.gov.approve("P1", same_principal_token)

        # Rejected identity reuse must not consume the approval nonce.
        used = self.conn.execute(
            "SELECT COUNT(*) FROM used_authorizations"
        ).fetchone()[0]
        self.assertEqual(used, 1)  # only the verification token was consumed
        self.assertEqual(self.gov.get_proposal("P1")["status"], "verified")

    def test_full_happy_path_applies_new_version(self):
        self.gov.propose("P1", NEW_THRESHOLDS, "收紧ECE阈值")
        self.verify()
        self.approve()
        self.assertEqual(self.gov.current_version(), 2)
        self.assertEqual(self.gov.current_config()["thresholds"]["ece_max"], 0.08)
        self.assertEqual(self.gov.get_proposal("P1")["status"], "applied")
        on_disk = json.loads(Path(self.config_path).read_text(encoding="utf-8"))
        self.assertEqual(on_disk["thresholds"]["ece_max"], 0.08)

    def test_rollback_restores_and_keeps_history(self):
        self.gov.propose("P1", NEW_THRESHOLDS, "收紧")
        self.verify()
        self.approve()
        token = self.token("authorizer", "rollback", "1")
        new_version = self.gov.rollback(1, token, "回退验证")
        self.assertEqual(new_version, 3)
        self.assertEqual(self.gov.current_config()["thresholds"]["ece_max"], 0.10)
        v2 = self.conn.execute(
            "SELECT rollback_from FROM config_versions WHERE version=3").fetchone()
        self.assertEqual(v2[0], 1)

    def test_rollback_requires_signed_authorizer_and_valid_target(self):
        with self.assertRaises(GovernanceError):
            self.gov.rollback(1, EVOLUTION_ACTOR, "演化柱无权回退")
        with self.assertRaises(GovernanceError):
            self.gov.rollback(99, self.token("authorizer", "rollback", "99"), "目标不存在")


if __name__ == "__main__":
    unittest.main(verbosity=2)
