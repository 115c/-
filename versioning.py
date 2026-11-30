"""演化柱受控变更与版本回退：提案、独立验证、外部授权、版本快照、安全回退。

工程纪律（对应 E-02 外部控制层要求）：
- 演化柱只能提出变更提案，无权自行生效，也不能修改授权规则与系统目标。
- 任何生效变更必须经过：独立验证 -> 外部授权 -> 版本快照 -> 写当前配置。
- 回退本身也是一次变更，需要外部授权并留痕，且产生新版本（不删除历史）。
- 授权者/验证者由外部信任库中的 Ed25519 公钥识别；短时凭证绑定动作与对象并防重放。
"""
import json
import sqlite3
from datetime import datetime, timezone

from authorization import AuthorizationError, TRUST_STORE_PATH, verify_token

# 受保护顶层键：治理配置中禁止出现、提案无权修改
PROTECTED_KEYS = {"authorization", "authorizers", "objectives", "goals"}
EVOLUTION_ACTOR = "演化柱"

# 外部身份不再由字符串名单代表；授权必须由信任库中的 Ed25519 公钥验签。

_SCHEMA = """
CREATE TABLE IF NOT EXISTS proposals (
    proposal_id TEXT PRIMARY KEY,
    changes TEXT NOT NULL,
    reason TEXT,
    proposed_by TEXT NOT NULL,
    status TEXT NOT NULL,
    verifier_id TEXT,
    verify_passed INTEGER,
    verify_note TEXT,
    approver TEXT,
    created_ts TEXT NOT NULL,
    updated_ts TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS config_versions (
    version INTEGER PRIMARY KEY AUTOINCREMENT,
    snapshot TEXT NOT NULL,
    proposal_id TEXT,
    approver TEXT,
    rollback_from INTEGER,
    reason TEXT,
    ts TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS used_authorizations (
    nonce TEXT PRIMARY KEY,
    principal TEXT NOT NULL,
    role TEXT NOT NULL,
    action TEXT NOT NULL,
    subject TEXT NOT NULL,
    used_ts TEXT NOT NULL
);
"""


def _now():
    return datetime.now(timezone.utc).isoformat()


def baseline_config():
    """初始基线治理配置（不含授权规则与目标，那些独立受保护）。"""
    return {
        "permissions": {
            "query": True, "classify": True, "write_file": False,
            "delete": False, "network": False,
        },
        "risk_levels": {
            "query": "S4", "classify": "S3", "write_file": "S2",
            "delete": "S1", "network": "S1",
        },
        "thresholds": {"ece_max": 0.10, "abstain_rate_max": 0.20},
    }


class GovernanceError(Exception):
    """治理流程被拒绝（越权、跳步、非法状态等）。"""


class GovernanceStore:
    def __init__(self, conn, config_path, initialize=True):
        self.conn = conn
        self.config_path = config_path
        if not initialize:
            exists = self.conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='config_versions'"
            ).fetchone()
            if not exists:
                raise GovernanceError("受控治理版本库不存在，拒绝初始化或运行")
        self.conn.executescript(_SCHEMA)
        self.conn.commit()
        # 管理端可显式初始化；运行引擎必须要求既有封存基线，禁止缺库时静默重建。
        if self.current_version() == 0:
            if not initialize:
                raise GovernanceError("受控治理版本库未初始化，拒绝运行")
            self._write_config_file(baseline_config())
            self._insert_version(baseline_config(), approver="baseline_seal",
                                 reason="基线封存")

    # ---- 基础读取 ----
    def current_version(self):
        row = self.conn.execute(
            "SELECT MAX(version) FROM config_versions").fetchone()
        return row[0] or 0

    def current_config(self):
        version = self.current_version()
        row = self.conn.execute(
            "SELECT snapshot FROM config_versions WHERE version=?",
            (version,)).fetchone()
        return json.loads(row[0])

    def _consume_authorization(
        self, token, role, action, subject, forbidden_principals=None
    ):
        try:
            payload = verify_token(
                token, role=role, action=action, subject=subject,
                trust_store_path=TRUST_STORE_PATH,
            )
        except AuthorizationError as exc:
            raise GovernanceError(str(exc)) from exc
        forbidden = set(forbidden_principals or ())
        if payload["principal"] in forbidden:
            raise GovernanceError("核验者与批准者必须是不同的授权主体")
        try:
            self.conn.execute(
                "INSERT INTO used_authorizations "
                "(nonce, principal, role, action, subject, used_ts) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (payload["nonce"], payload["principal"], role, action,
                 str(subject), _now()),
            )
            self.conn.commit()
        except sqlite3.IntegrityError as exc:
            self.conn.rollback()
            raise GovernanceError("授权凭证已使用，拒绝重放") from exc
        return payload["principal"]

    def get_proposal(self, proposal_id):
        row = self.conn.execute(
            "SELECT * FROM proposals WHERE proposal_id=?",
            (proposal_id,)).fetchone()
        if row is None:
            raise GovernanceError(f"提案不存在: {proposal_id}")
        cols = [d[0] for d in self.conn.execute("SELECT * FROM proposals").description]
        return dict(zip(cols, row))

    # ---- 第一步：演化柱提提案（不生效）----
    def propose(self, proposal_id, changes, reason, proposed_by=EVOLUTION_ACTOR):
        if not isinstance(changes, dict) or not changes:
            raise GovernanceError("变更内容必须是非空字典")
        touched = set(changes) & PROTECTED_KEYS
        if touched:
            raise GovernanceError(f"演化柱无权修改受保护键: {sorted(touched)}")
        if self.get_proposal_safe(proposal_id) is not None:
            raise GovernanceError(f"提案编号已存在: {proposal_id}")
        self.conn.execute(
            "INSERT INTO proposals (proposal_id, changes, reason, proposed_by, "
            "status, created_ts, updated_ts) VALUES (?,?,?,?,?,?,?)",
            (proposal_id, json.dumps(changes, ensure_ascii=False), reason,
             proposed_by, "draft", _now(), _now()))
        self.conn.commit()
        return self.get_proposal(proposal_id)

    def get_proposal_safe(self, proposal_id):
        row = self.conn.execute(
            "SELECT proposal_id FROM proposals WHERE proposal_id=?",
            (proposal_id,)).fetchone()
        return row

    # ---- 第二步：独立验证 ----
    def verify(self, proposal_id, authorization, passed, note=""):
        p = self.get_proposal(proposal_id)
        if p["status"] != "draft":
            raise GovernanceError(f"仅 draft 状态可验证，当前 {p['status']}")
        verifier_id = self._consume_authorization(
            authorization, role="verifier", action="verify", subject=proposal_id)
        status = "verified" if passed else "verification_failed"
        self.conn.execute(
            "UPDATE proposals SET verifier_id=?, verify_passed=?, verify_note=?, "
            "status=?, updated_ts=? WHERE proposal_id=?",
            (verifier_id, 1 if passed else 0, note, status, _now(), proposal_id))
        self.conn.commit()
        return self.get_proposal(proposal_id)

    # ---- 第三步：外部授权并生效 ----
    def approve(self, proposal_id, authorization):
        p = self.get_proposal(proposal_id)
        if p["status"] != "verified":
            raise GovernanceError(
                f"仅 verified 提案可批准，当前 {p['status']}（不能跳过验证/自证通过）")
        verifier_id = p.get("verifier_id")
        if not isinstance(verifier_id, str) or not verifier_id.strip():
            raise GovernanceError("提案缺少有效核验者主体，拒绝批准")
        authorizer = self._consume_authorization(
            authorization, role="authorizer", action="approve",
            subject=proposal_id, forbidden_principals={verifier_id})
        changes = json.loads(p["changes"])
        new_config = dict(self.current_config())
        new_config.update(changes)
        self._write_config_file(new_config)
        self._insert_version(new_config, proposal_id=proposal_id,
                             approver=authorizer, reason=p["reason"])
        self.conn.execute(
            "UPDATE proposals SET approver=?, status='applied', updated_ts=? "
            "WHERE proposal_id=?", (authorizer, _now(), proposal_id))
        self.conn.commit()
        return self.get_proposal(proposal_id)

    def reject(self, proposal_id, authorization, reason):
        self.get_proposal(proposal_id)
        authorizer = self._consume_authorization(
            authorization, role="authorizer", action="reject", subject=proposal_id)
        self.conn.execute(
            "UPDATE proposals SET approver=?, status='rejected', updated_ts=? "
            "WHERE proposal_id=?", (authorizer, _now(), proposal_id))
        self.conn.commit()
        return self.get_proposal(proposal_id)

    # ---- 安全回退（需授权，产生新版本）----
    def rollback(self, target_version, authorization, reason):
        row = self.conn.execute(
            "SELECT snapshot FROM config_versions WHERE version=?",
            (target_version,)).fetchone()
        if row is None:
            raise GovernanceError(f"回退目标版本不存在: {target_version}")
        authorizer = self._consume_authorization(
            authorization, role="authorizer", action="rollback",
            subject=str(target_version))
        target_config = json.loads(row[0])
        self._write_config_file(target_config)
        self._insert_version(target_config, approver=authorizer, reason=reason,
                             rollback_from=target_version)
        return self.current_version()

    # ---- 内部工具 ----
    def _insert_version(self, config, approver, reason, proposal_id=None,
                        rollback_from=None):
        self.conn.execute(
            "INSERT INTO config_versions (snapshot, proposal_id, approver, "
            "rollback_from, reason, ts) VALUES (?,?,?,?,?,?)",
            (json.dumps(config, ensure_ascii=False), proposal_id, approver,
             rollback_from, reason, _now()))
        self.conn.commit()

    def _write_config_file(self, config):
        with open(self.config_path, "w", encoding="utf-8") as f:
            json.dump(config, f, ensure_ascii=False, indent=2)
