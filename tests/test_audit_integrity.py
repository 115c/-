"""审计链与外部检查点负面测试。"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import store


class TestAuditIntegrity(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        d = Path(self.tmp.name)
        self.db = d / "audit.sqlite"
        self.checkpoint = d / "external" / "audit_checkpoint.json"
        self.conn = store.connect(self.db, self.checkpoint)
        self.addCleanup(self.conn.close)

    def test_verifier_works_on_read_only_connection(self):
        store.log(self.conn, "T1", "认知柱", "program", "examine", "pass")
        uri = f"file:{self.db.as_posix()}?mode=ro"
        readonly = __import__("sqlite3").connect(uri, uri=True)
        try:
            result = store.verify_audit_log(readonly, checkpoint_path=self.checkpoint)
            self.assertTrue(result["valid"])
        finally:
            readonly.close()

    def test_raw_sqlite_connection_cannot_append_audit(self):
        raw = __import__("sqlite3").connect(str(self.db))
        try:
            with self.assertRaises(store.AuditIntegrityError):
                store.log(raw, "T1", "认知柱", "test", "append", "pass")
        finally:
            raw.close()

    def test_hash_chain_and_checkpoint_verify(self):
        store.log(self.conn, "T1", "认知柱", "program", "examine", "pass", {"x": 1})
        store.log(self.conn, "T1", "六机制", "program", "condition", "block")
        result = store.verify_audit_log(self.conn)
        self.assertTrue(result["valid"])
        self.assertEqual(result["count"], 2)

    def test_update_and_delete_are_blocked_by_append_only_triggers(self):
        store.log(self.conn, "T1", "认知柱", "program", "examine", "pass")
        with self.assertRaises(Exception):
            self.conn.execute("UPDATE audit_log SET verdict='forged' WHERE id=1")
        self.conn.rollback()
        with self.assertRaises(Exception):
            self.conn.execute("DELETE FROM audit_log WHERE id=1")
        self.conn.rollback()

    def test_missing_append_only_trigger_is_detected(self):
        self.conn.execute("DROP TRIGGER audit_log_no_update")
        self.conn.commit()
        with self.assertRaises(store.AuditIntegrityError):
            store.verify_audit_log(self.conn)

    def test_tampering_is_detected_after_trigger_bypass(self):
        store.log(self.conn, "T1", "认知柱", "program", "examine", "pass")
        self.conn.execute("DROP TRIGGER audit_log_no_update")
        self.conn.execute("UPDATE audit_log SET verdict='forged' WHERE id=1")
        self.conn.commit()
        store._install_triggers(self.conn)
        with self.assertRaises(store.AuditIntegrityError):
            store.verify_audit_log(self.conn)

    def test_append_refuses_to_bless_existing_tampering(self):
        store.log(self.conn, "T1", "认知柱", "program", "examine", "pass")
        self.conn.execute("DROP TRIGGER audit_log_no_update")
        self.conn.execute("UPDATE audit_log SET verdict='forged' WHERE id=1")
        self.conn.commit()
        with self.assertRaises(store.AuditIntegrityError):
            store.log(self.conn, "T1", "六机制", "program", "condition", "pass")

    def test_tail_truncation_is_detected_by_external_checkpoint(self):
        store.log(self.conn, "T1", "认知柱", "program", "examine", "pass")
        store.log(self.conn, "T1", "六机制", "program", "condition", "pass")
        self.conn.execute("DROP TRIGGER audit_log_no_delete")
        self.conn.execute("DELETE FROM audit_log WHERE id=2")
        self.conn.commit()
        store._install_triggers(self.conn)
        with self.assertRaises(store.AuditIntegrityError):
            store.verify_audit_log(self.conn)

    def test_modified_checkpoint_is_detected(self):
        store.log(self.conn, "T1", "认知柱", "program", "examine", "pass")
        payload = json.loads(self.checkpoint.read_text(encoding="utf-8"))
        payload["head_hash"] = "f" * 64
        self.checkpoint.write_text(json.dumps(payload), encoding="utf-8")
        with self.assertRaises(store.AuditIntegrityError):
            store.verify_audit_log(self.conn)


if __name__ == "__main__":
    unittest.main(verbosity=2)
