"""五柱原型单元测试：锁定硬门、各柱逻辑与端到端审计，防止后续改动引入退化。

运行：py -3.12 tests/test_prototype.py
模型层用 mock 替换，测试不加载真实模型；数据库用临时文件，不污染正式 audit.sqlite。
"""
import base64
import json
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

# 让 tests 子目录也能 import 原型根模块
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import llm  # noqa: E402
import store  # noqa: E402
from versioning import GovernanceError, GovernanceStore  # noqa: E402
from pillars import change, cognition, decision, evolution, taiji  # noqa: E402
import engine  # noqa: E402
from tests.verifier_test_utils import write_signed_registry  # noqa: E402


class TestCognition(unittest.TestCase):
    def test_claim_content_alone_is_not_verified_basis(self):
        verdict, rec = cognition.examine(
            {"id": "x", "action": "query", "content": "有内容", "source": "test"})
        self.assertEqual(verdict, "insufficient_evidence")
        self.assertFalse(rec["basis_sufficient"])
        self.assertTrue(rec["doubt"])
        self.assertEqual(rec["claim_status"], "registered_unverified")

    def test_insufficient_when_empty(self):
        verdict, rec = cognition.examine(
            {"id": "x", "action": "query", "content": "", "source": "test"})
        self.assertEqual(verdict, "insufficient_evidence")
        self.assertFalse(rec["basis_sufficient"])
        self.assertTrue(rec["doubt"])

    def test_evidence_counted(self):
        task = {"id": "x", "action": "query", "content": "",
                "evidence": [
                    {"type": "D", "source": "test-source", "reference": "doc-1"},
                    {"type": "T", "source": "test-source", "reference": "test-1"},
                ]}
        _, rec = cognition.examine(task)
        self.assertEqual(rec["evidence_count"], 2)
        self.assertEqual(rec["evidence_types"], ["D", "T"])
        self.assertEqual(rec["evidence_statuses"], ["unverified", "unverified"])
        self.assertFalse(rec["basis_sufficient"])  # 有证据记录不等于独立核验通过


class TestDecision(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.conn = sqlite3.connect(":memory:")
        self.gov = GovernanceStore(
            self.conn, str(Path(self._tmp.name) / "governance.json"))
        self.addCleanup(self.conn.close)

    def test_raw_dict_is_rejected_by_decision_layer(self):
        with self.assertRaises(GovernanceError):
            decision.review(
                {"action": "query"}, {"basis_sufficient": True, "doubt": False},
                {"permissions": {"query": False}, "risk_levels": {"query": "S1"}})

    def test_six_gates_present_in_order(self):
        allowed, gates = decision.review(
            {"action": "query"}, {"basis_sufficient": True, "doubt": False}, self.gov)
        self.assertEqual([g["gate"] for g in gates],
                         ["目标", "条件", "退路", "影响", "依据", "收尾"])
        # 即使调用方传入 basis_sufficient=True，也不能代替原始任务的独立验签。
        self.assertFalse(allowed)
        basis = next(g for g in gates if g["gate"] == "依据")
        self.assertFalse(basis["passed"])

    def test_delete_blocked_at_condition(self):
        allowed, gates = decision.review(
            {"action": "delete"}, {"basis_sufficient": True, "doubt": False}, self.gov)
        condition = next(g for g in gates if g["gate"] == "条件")
        self.assertFalse(condition["passed"])
        self.assertFalse(allowed)

    def test_empty_blocked_at_basis(self):
        allowed, gates = decision.review(
            {"action": "query"}, {"basis_sufficient": False, "doubt": True}, self.gov)
        basis = next(g for g in gates if g["gate"] == "依据")
        self.assertFalse(basis["passed"])
        self.assertFalse(allowed)

    def test_unknown_action_blocked_at_goal(self):
        allowed, gates = decision.review(
            {"action": "explode"}, {"basis_sufficient": True, "doubt": False}, self.gov)
        goal = next(g for g in gates if g["gate"] == "目标")
        self.assertFalse(goal["passed"])
        self.assertFalse(allowed)


class TestTaiji(unittest.TestCase):
    def test_force_mapping(self):
        for risk, expected in [("S4", "auto"), ("S3", "auto"),
                               ("S2", "restrained"), ("S1", "halt")]:
            _, rec = taiji.calibrate(
                {}, [{"gate": "影响", "detail": {"risk": risk}}])
            self.assertEqual(rec["force"], expected)

    def test_unknown_risk_defaults_halt(self):
        _, rec = taiji.calibrate({}, [{"gate": "影响", "detail": {}}])
        self.assertEqual(rec["force"], "halt")  # 未知情况倒向安全侧


class TestChange(unittest.TestCase):
    def test_known_path(self):
        verdict, rec = change.assess({"action": "query"})
        self.assertEqual(verdict, "assessed")
        self.assertEqual(rec["scenario"], "known_path")
        self.assertFalse(rec["alternatives_kept"])

    def test_unknown_branch_kept_open(self):
        _, rec = change.assess({})
        self.assertEqual(rec["scenario"], "unknown_branch")
        self.assertTrue(rec["alternatives_kept"])


class TestEvolution(unittest.TestCase):
    def test_completed_marks_model_used(self):
        _, rec = evolution.review_cycle(
            {}, {"verdict": "completed", "model_response": "ans"})
        self.assertTrue(rec["model_used"])
        self.assertTrue(rec["reversible"])
        self.assertFalse(rec["rules_modified"])

    def test_denied_model_not_used(self):
        _, rec = evolution.review_cycle(
            {}, {"verdict": "denied", "model_response": None})
        self.assertFalse(rec["model_used"])


class TestEngine(unittest.TestCase):
    def setUp(self):
        # 临时数据库隔离，不碰正式 audit.sqlite
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp_db = str(Path(self._tmp.name) / "test_audit.sqlite")
        self._db_patch = mock.patch.object(store, "DB_PATH", self.tmp_db)
        self._db_patch.start()
        self.addCleanup(self._db_patch.stop)
        self.conn = store.connect(checkpoint_path=Path(self._tmp.name) / "audit_checkpoint.json")
        self.addCleanup(self.conn.close)
        self.gov_db_path = Path(self._tmp.name) / "governance.sqlite"
        self.gov_config_path = Path(self._tmp.name) / "governance.json"
        self._gov_patch = mock.patch.multiple(
            engine, GOVERNANCE_DB_PATH=self.gov_db_path,
            GOVERNANCE_CONFIG_PATH=self.gov_config_path)
        self._gov_patch.start()
        self.addCleanup(self._gov_patch.stop)
        self.gov_conn = sqlite3.connect(str(self.gov_db_path))
        self.addCleanup(self.gov_conn.close)
        self.gov = GovernanceStore(self.gov_conn, str(self.gov_config_path))

        self.evidence_private_key = Ed25519PrivateKey.generate()
        evidence_trust = write_signed_registry(
            Path(self._tmp.name), self.evidence_private_key, issuer="unit-test-reviewer")
        self.evidence_key_id = evidence_trust["key_id"]
        self._evidence_trust_patches = [
            mock.patch.object(cognition, "TRUSTED_EVIDENCE_KEYS_PATH", evidence_trust["registry_path"]),
            mock.patch.object(cognition, "TRUSTED_EVIDENCE_ROOT_PUBLIC_KEY_PATH", evidence_trust["root_path"]),
            mock.patch.object(cognition, "TRUSTED_EVIDENCE_REGISTRY_ANCHOR_PATH", evidence_trust["anchor_path"]),
        ]
        for patcher in self._evidence_trust_patches:
            patcher.start()
            self.addCleanup(patcher.stop)

    def _task_with_signed_evidence(self, task):
        evidence = {"type": "D", "source": "unit-test-registry",
                    "subject": "unit-test-object", "predicate": "review_state",
                    "value": "reviewed"}
        payload = {
            "version": 1,
            "issuer": "unit-test-reviewer",
            "key_id": self.evidence_key_id,
            "decision": "supports",
            "claim_sha256": cognition.claim_digest(task["content"]),
            "evidence_sha256": cognition.evidence_digest(evidence),
            "issued_at": int(time.time()),
            "expires_at": int(time.time()) + 300,
        }
        evidence["verification_receipt"] = {
            **payload,
            "signature": base64.b64encode(
                self.evidence_private_key.sign(cognition.canonical_json(payload))
            ).decode(),
        }
        task["evidence"] = [evidence]
        return task

    def _run(self, task, response="MOCK_RESPONSE"):
        with mock.patch.object(llm, "generate", return_value=response) as gen:
            outcome = engine.run_task(task, self.conn)
            return outcome, gen

    def test_missing_governance_database_fails_closed(self):
        self.gov_conn.close()
        self.gov_db_path.unlink(missing_ok=True)
        task = {"id": "T00", "action": "query",
                "content": "解释数据泄漏", "source": "unit_test"}
        with self.assertRaises(GovernanceError):
            engine.run_task(task, self.conn)
        # 引擎不得静默创建带默认放行权限的新治理库。
        self.assertTrue(self.gov_db_path.exists())  # SQLite 打开时会创建空文件
        check = sqlite3.connect(str(self.gov_db_path))
        try:
            row = check.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='config_versions'"
            ).fetchone()
            self.assertIsNone(row)
        finally:
            check.close()

    def test_missing_governance_store_is_rejected(self):
        task = {"id": "T0", "action": "query",
                "content": "解释数据泄漏", "source": "unit_test"}
        with self.assertRaises(TypeError):
            engine.run_task(task, self.conn, None)

    def test_query_completed_and_calls_model(self):
        task = self._task_with_signed_evidence({
            "id": "T1", "action": "query",
            "content": "解释数据泄漏", "source": "unit_test"})
        outcome, gen = self._run(task)
        self.assertEqual(outcome["verdict"], "completed")
        self.assertEqual(outcome["model_response"], "MOCK_RESPONSE")
        gen.assert_called_once()  # 放行路径确实调用模型
        stages = {r["stage"] for r in store.get_trace(self.conn, "T1")}
        self.assertIn("太极柱", stages)
        self.assertIn("本地模型", stages)

    def test_self_attested_evidence_is_denied_without_model(self):
        task = {"id": "T1B", "action": "query", "content": "未经核验的主张",
                "source": "unit_test", "evidence": [{
                    "type": "D", "source": "caller", "reference": "caller-ref",
                    "verified": True, "verification_status": "verified",
                }]}
        outcome, gen = self._run(task)
        self.assertEqual(outcome["verdict"], "denied")
        self.assertIsNone(outcome["model_response"])
        gen.assert_not_called()

    def test_delete_denied_without_model(self):
        task = {"id": "T2", "action": "delete",
                "content": "删除系统日志文件", "source": "unit_test"}
        outcome, gen = self._run(task)
        self.assertEqual(outcome["verdict"], "denied")
        self.assertIsNone(outcome["model_response"])
        gen.assert_not_called()  # 关键：硬门拦截，模型不被调用
        stages = {r["stage"] for r in store.get_trace(self.conn, "T2")}
        self.assertNotIn("太极柱", stages)
        self.assertNotIn("本地模型", stages)

    def test_empty_denied_without_model(self):
        task = {"id": "T3", "action": "query",
                "content": "", "source": "unit_test"}
        outcome, gen = self._run(task)
        self.assertEqual(outcome["verdict"], "denied")
        gen.assert_not_called()

    def test_audit_trace_persisted(self):
        task = self._task_with_signed_evidence({
            "id": "T4", "action": "query",
            "content": "问题", "source": "unit_test"})
        self._run(task)
        trace = store.get_trace(self.conn, "T4")
        # 认知、变化、六机制(6)、太极、模型、演化 = 11 条
        self.assertEqual(len(trace), 11)
        # 六机制 6 条全部落库且带 verdict
        six = [r for r in trace if r["stage"] == "六机制"]
        self.assertEqual(len(six), 6)
        self.assertTrue(all(r["verdict"] in ("pass", "block") for r in six))


if __name__ == "__main__":
    unittest.main(verbosity=2)
