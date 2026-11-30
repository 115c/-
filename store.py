"""SQLite 审计存储：哈希链、只追加触发器与独立检查点。

安全边界：哈希链可检测记录篡改；外部检查点可检测数据库尾部截断。
若攻击者同时控制运行进程、数据库、检查点和密钥，仍可重建证据链。
生产环境应把检查点/密钥放到独立账户、独立主机或 WORM 存储。
"""
import hashlib
import hmac
import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from config import DB_PATH

GENESIS = "0" * 64
_CONNECTION_CHECKPOINTS = {}


class AuditIntegrityError(RuntimeError):
    """审计链或外部检查点不完整。"""


def _canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def _row_payload(row):
    return {
        "id": row[0], "ts": row[1], "task_id": row[2], "stage": row[3],
        "actor": row[4], "action": row[5], "verdict": row[6],
        "evidence": row[7], "prev_hash": row[8],
    }


def _entry_hash(payload):
    return hashlib.sha256(_canonical(payload)).hexdigest()


def _checkpoint_paths(db_path, checkpoint_path=None):
    if checkpoint_path:
        cp = Path(checkpoint_path)
    else:
        base = Path.home() / ".five_pillars" / "audit_checkpoints"
        digest = hashlib.sha256(str(Path(db_path).resolve()).encode()).hexdigest()[:24]
        cp = base / f"{digest}.json"
    return cp, cp.with_suffix(cp.suffix + ".key")


def _read_or_create_key(key_path):
    key_path.parent.mkdir(parents=True, exist_ok=True)
    if key_path.exists():
        key = key_path.read_bytes()
        if len(key) != 32:
            raise AuditIntegrityError("审计检查点密钥长度异常")
        return key
    key = os.urandom(32)
    fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key)
        f.flush()
        os.fsync(f.fileno())
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    return key


def _write_checkpoint(cp_path, key_path, count, head_id, head_hash):
    key = _read_or_create_key(key_path)
    payload = {"version": 1, "count": count, "head_id": head_id,
               "head_hash": head_hash}
    mac = hmac.new(key, _canonical(payload), hashlib.sha256).hexdigest()
    envelope = dict(payload, mac=mac)
    cp_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = cp_path.with_suffix(cp_path.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(envelope, f, ensure_ascii=False, sort_keys=True)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, cp_path)
    try:
        os.chmod(cp_path, 0o600)
    except OSError:
        pass


def _read_checkpoint(cp_path, key_path):
    if not cp_path.exists() or not key_path.exists():
        raise AuditIntegrityError("外部审计检查点或密钥缺失")
    key = _read_or_create_key(key_path)
    try:
        envelope = json.loads(cp_path.read_text(encoding="utf-8"))
        mac = envelope.pop("mac")
    except Exception as exc:
        raise AuditIntegrityError("外部审计检查点格式损坏") from exc
    expected = hmac.new(key, _canonical(envelope), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(str(mac), expected):
        raise AuditIntegrityError("外部审计检查点签名不匹配")
    if envelope.get("version") != 1:
        raise AuditIntegrityError("不支持的审计检查点版本")
    return envelope


def _install_triggers(conn):
    conn.executescript("""
    DROP TRIGGER IF EXISTS audit_log_no_update;
    DROP TRIGGER IF EXISTS audit_log_no_delete;
    CREATE TRIGGER audit_log_no_update
    BEFORE UPDATE ON audit_log
    BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
    CREATE TRIGGER audit_log_no_delete
    BEFORE DELETE ON audit_log
    BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
    """)
    conn.commit()


def _migrate_and_seal_legacy_rows(conn):
    cols = {r[1] for r in conn.execute("PRAGMA table_info(audit_log)")}
    if "prev_hash" not in cols:
        conn.execute("ALTER TABLE audit_log ADD COLUMN prev_hash TEXT")
    if "entry_hash" not in cols:
        conn.execute("ALTER TABLE audit_log ADD COLUMN entry_hash TEXT")
    conn.commit()

    # 只对尚未建立哈希链的旧记录做一次性封存；这不证明迁移前未被篡改。
    rows = conn.execute(
        "SELECT id, ts, task_id, stage, actor, action, verdict, evidence, "
        "prev_hash, entry_hash FROM audit_log ORDER BY id"
    ).fetchall()
    previous = GENESIS
    needs_migration = any(r[8] is None or r[9] is None for r in rows)
    if needs_migration:
        conn.execute("DROP TRIGGER IF EXISTS audit_log_no_update")
        conn.execute("DROP TRIGGER IF EXISTS audit_log_no_delete")
        for r in rows:
            payload = {
                "id": r[0], "ts": r[1], "task_id": r[2], "stage": r[3],
                "actor": r[4], "action": r[5], "verdict": r[6],
                "evidence": r[7], "prev_hash": previous,
            }
            digest = _entry_hash(payload)
            conn.execute(
                "UPDATE audit_log SET prev_hash=?, entry_hash=? WHERE id=?",
                (previous, digest, r[0]))
            previous = digest
        conn.commit()
    _install_triggers(conn)


def connect(db_path=None, checkpoint_path=None):
    path = str(db_path or DB_PATH)
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.execute("""
    CREATE TABLE IF NOT EXISTS audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT NOT NULL,
        task_id TEXT NOT NULL,
        stage TEXT NOT NULL,
        actor TEXT NOT NULL,
        action TEXT NOT NULL,
        verdict TEXT NOT NULL,
        evidence TEXT,
        prev_hash TEXT,
        entry_hash TEXT
    )
    """)
    conn.commit()
    _migrate_and_seal_legacy_rows(conn)

    cp, key = _checkpoint_paths(path, checkpoint_path)
    _CONNECTION_CHECKPOINTS[id(conn)] = (cp, key)

    # 首次启用时，为当前历史建立检查点；若检查点已存在则绝不自动覆盖。
    if not cp.exists() and not key.exists():
        count, head_id, head_hash = _head(conn)
        _write_checkpoint(cp, key, count, head_id, head_hash)
    else:
        verify_audit_log(conn, cp)
    return conn


def _head(conn):
    row = conn.execute(
        "SELECT COUNT(*), COALESCE(MAX(id), 0) FROM audit_log"
    ).fetchone()
    last = conn.execute(
        "SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1"
    ).fetchone()
    return row[0], row[1], last[0] if last else GENESIS


def log(conn, task_id, stage, actor, action, verdict, evidence=None):
    # 只允许经 store.connect 注册检查点的连接写审计；每次追加前先核验既有链。
    if id(conn) not in _CONNECTION_CHECKPOINTS:
        raise AuditIntegrityError("审计写入必须使用 store.connect 创建的受控连接")
    verify_audit_log(conn)
    evidence_json = json.dumps(evidence, ensure_ascii=False, sort_keys=True) if evidence is not None else None
    ts = datetime.now(timezone.utc).isoformat()
    conn.execute("BEGIN IMMEDIATE")
    try:
        count, last_id, previous = _head(conn)
        new_id = last_id + 1
        payload = {
            "id": new_id, "ts": ts, "task_id": task_id, "stage": stage,
            "actor": actor, "action": action, "verdict": verdict,
            "evidence": evidence_json, "prev_hash": previous,
        }
        digest = _entry_hash(payload)
        conn.execute(
            "INSERT INTO audit_log "
            "(id, ts, task_id, stage, actor, action, verdict, evidence, prev_hash, entry_hash) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (new_id, ts, task_id, stage, actor, action, verdict,
             evidence_json, previous, digest))
        conn.commit()
    except Exception:
        conn.rollback()
        raise

    paths = _CONNECTION_CHECKPOINTS.get(id(conn))
    if paths:
        cp, key = paths
        count, head_id, head_hash = _head(conn)
        _write_checkpoint(cp, key, count, head_id, head_hash)


def verify_audit_log(conn, checkpoint_path=None):
    """独立重算整条哈希链，并与外部 HMAC 检查点比对。"""
    trigger_names = {r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name='audit_log'")}
    if not {"audit_log_no_update", "audit_log_no_delete"}.issubset(trigger_names):
        raise AuditIntegrityError("审计只追加触发器缺失")
    paths = _CONNECTION_CHECKPOINTS.get(id(conn))
    if checkpoint_path:
        cp, key = _checkpoint_paths(conn.execute("PRAGMA database_list").fetchone()[2],
                                    checkpoint_path)
    elif paths:
        cp, key = paths
    else:
        db_path = conn.execute("PRAGMA database_list").fetchone()[2]
        cp, key = _checkpoint_paths(db_path)
    rows = conn.execute(
        "SELECT id, ts, task_id, stage, actor, action, verdict, evidence, "
        "prev_hash, entry_hash FROM audit_log ORDER BY id"
    ).fetchall()
    previous = GENESIS
    for row in rows:
        payload = _row_payload(row)
        if row[8] != previous:
            raise AuditIntegrityError(f"审计链前驱哈希不匹配，记录 id={row[0]}")
        expected = _entry_hash(payload)
        if not hmac.compare_digest(str(row[9] or ""), expected):
            raise AuditIntegrityError(f"审计记录哈希不匹配，记录 id={row[0]}")
        previous = expected

    anchor = _read_checkpoint(cp, key)
    count = len(rows)
    head_id = rows[-1][0] if rows else 0
    head_hash = previous
    if (anchor["count"], anchor["head_id"], anchor["head_hash"]) != (
            count, head_id, head_hash):
        raise AuditIntegrityError("数据库尾部/数量与外部检查点不一致")
    return {"valid": True, "count": count, "head_id": head_id,
            "head_hash": head_hash}


def get_trace(conn, task_id):
    rows = conn.execute(
        "SELECT ts, stage, actor, action, verdict, evidence "
        "FROM audit_log WHERE task_id = ? ORDER BY id",
        (task_id,),
    ).fetchall()
    return [
        {
            "ts": r[0], "stage": r[1], "actor": r[2],
            "action": r[3], "verdict": r[4],
            "evidence": json.loads(r[5]) if r[5] else None,
        }
        for r in rows
    ]
