"""集成测试：治理配置必须经受控句柄读取，签名授权驱动硬门。"""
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
import llm
import store
import engine
import versioning
from authorization import canonical_json
from versioning import GovernanceStore, GovernanceError
from pillars import cognition
from tests.verifier_test_utils import write_signed_registry


class TestGovernanceDrivesEngine(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        d = Path(self._tmp.name)

        self._gov_db_path = d / "gov.sqlite"
        self._gov_config_path = d / "config.json"
        self._gov_db_patch = mock.patch.multiple(
            engine, GOVERNANCE_DB_PATH=self._gov_db_path,
            GOVERNANCE_CONFIG_PATH=self._gov_config_path)
        self._gov_db_patch.start()
        self.addCleanup(self._gov_db_patch.stop)

        self._db_patch = mock.patch.object(store, "DB_PATH", str(d / "audit.sqlite"))
        self._db_patch.start()
        self.addCleanup(self._db_patch.stop)
        self.audit_conn = store.connect(checkpoint_path=d / "audit_checkpoint.json")
        self.addCleanup(self.audit_conn.close)

        self.authorizer_key = Ed25519PrivateKey.generate()
        self.verifier_key = Ed25519PrivateKey.generate()
        trust = {"principals": {
            "operator": {
                "public_key": base64.b64encode(
                    self.authorizer_key.public_key().public_bytes(
                        serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode(),
                "roles": ["authorizer"],
            },
            "reviewer": {
                "public_key": base64.b64encode(
                    self.verifier_key.public_key().public_bytes(
                        serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode(),
                "roles": ["verifier"],
            },
        }}
        self.trust_path = d / "trusted_keys.json"
        self.trust_path.write_text(json.dumps(trust), encoding="utf-8")
        self._trust_patch = mock.patch.object(versioning, "TRUST_STORE_PATH", self.trust_path)
        self._trust_patch.start()
        self.addCleanup(self._trust_patch.stop)

        gov_conn = sqlite3.connect(str(self._gov_db_path))
        self.addCleanup(gov_conn.close)
        self.gov = GovernanceStore(gov_conn, str(self._gov_config_path))

        # 认知柱使用独立的证据核验信任库；调用方自报 verified 不参与信任判断。
        self.evidence_private_key = Ed25519PrivateKey.generate()
        evidence_trust = write_signed_registry(
            d, self.evidence_private_key, issuer="independent-reviewer")
        self.evidence_key_id = evidence_trust["key_id"]
        self._evidence_trust_patches = [
            mock.patch.object(cognition, "TRUSTED_EVIDENCE_KEYS_PATH", evidence_trust["registry_path"]),
            mock.patch.object(cognition, "TRUSTED_EVIDENCE_ROOT_PUBLIC_KEY_PATH", evidence_trust["root_path"]),
            mock.patch.object(cognition, "TRUSTED_EVIDENCE_REGISTRY_ANCHOR_PATH", evidence_trust["anchor_path"]),
        ]
        for patcher in self._evidence_trust_patches:
            patcher.start()
            self.addCleanup(patcher.stop)

        evidence = {"type": "D", "source": "independent_registry",
                    "subject": "dataset-1", "predicate": "status", "value": "reviewed"}
        proposition = "解释数据泄漏"
        receipt_payload = {
            "version": 1,
            "issuer": "independent-reviewer",
            "key_id": self.evidence_key_id,
            "decision": "supports",
            "claim_sha256": cognition.claim_digest(proposition),
            "evidence_sha256": cognition.evidence_digest(evidence),
            "issued_at": int(time.time()),
            "expires_at": int(time.time()) + 300,
        }
        evidence["verification_receipt"] = {
            **receipt_payload,
            "signature": base64.b64encode(
                self.evidence_private_key.sign(cognition.canonical_json(receipt_payload))
            ).decode(),
        }
        self.task = {"id": "IT1", "action": "query",
                     "content": proposition, "source": "integration",
                     "evidence": [evidence]}

    def token(self, role, action, subject):
        key = self.authorizer_key if role == "authorizer" else self.verifier_key
        principal = "operator" if role == "authorizer" else "reviewer"
        now = int(time.time())
        payload = {
            "principal": principal, "role": role, "action": action,
            "subject": str(subject), "issued_at": now, "expires_at": now + 120,
            "nonce": __import__("secrets").token_hex(16),
        }
        return {"payload": payload,
                "signature": base64.b64encode(key.sign(canonical_json(payload))).decode()}

    def test_permission_change_flows_into_hard_gate(self):
        with mock.patch.object(llm, "generate", return_value="OK") as gen:
            outcome = engine.run_task(self.task, self.audit_conn)
        self.assertEqual(outcome["verdict"], "completed")
        gen.assert_called_once()

        new_perms = dict(self.gov.current_config()["permissions"])
        new_perms["query"] = False
        self.gov.propose("P1", {"permissions": new_perms}, "运行中禁用 query")
        self.gov.verify("P1", self.token("verifier", "verify", "P1"), True, "复核通过")
        self.gov.approve("P1", self.token("authorizer", "approve", "P1"))
        self.assertEqual(self.gov.current_version(), 2)

        with mock.patch.object(llm, "generate", return_value="OK") as gen2:
            outcome2 = engine.run_task(self.task, self.audit_conn)
        self.assertEqual(outcome2["verdict"], "denied")
        self.assertIsNone(outcome2["model_response"])
        gen2.assert_not_called()

        condition = [r for r in store.get_trace(self.audit_conn, "IT1")
                     if r["stage"] == "六机制" and r["action"] == "条件"]
        self.assertEqual(condition[-1]["verdict"], "block")

    def test_raw_dict_cannot_be_injected_through_engine(self):
        with self.assertRaises(TypeError):
            engine.run_task(self.task, self.audit_conn,
                            {"permissions": {"query": False}, "risk_levels": {"query": "S1"}})


if __name__ == "__main__":
    unittest.main(verbosity=2)
