"""演化闭环演示：展示无真实外部签名凭证时拒绝授权。"""
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from versioning import GovernanceError, GovernanceStore
from authorization import TRUST_STORE_PATH

DEMO_DB = ROOT / "demo_governance.sqlite"
DEMO_CONFIG = ROOT / "demo_governance_config.json"


def main():
    # 仅清理本演示专用数据库/配置，不涉及正式治理库。
    DEMO_DB.unlink(missing_ok=True)
    DEMO_CONFIG.unlink(missing_ok=True)
    conn = sqlite3.connect(DEMO_DB)
    gov = GovernanceStore(conn, str(DEMO_CONFIG))
    print("基线版本：", gov.current_version())
    gov.propose("P1", {"thresholds": {"ece_max": 0.08}}, "演示受控提案")
    print("提案状态：", gov.get_proposal("P1")["status"])
    print("外部信任库：", TRUST_STORE_PATH)
    try:
        # 普通字符串不是身份凭证，必须拒绝。
        gov.verify("P1", "independent_reviewer", True, "演示")
    except GovernanceError as exc:
        print("预期拒绝：", exc)
    print("正式验证/批准需由独立人员使用 authorization_tools.py 签发短时凭证。")
    print("私钥不得进入模型进程、项目源码或治理数据库。")
    conn.close()


if __name__ == "__main__":
    main()
