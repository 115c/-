"""五柱最小原型演示：三条路径覆盖放行与两类拦截，权限由受控治理配置驱动。"""
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import engine  # noqa: E402
import store  # noqa: E402
from versioning import GovernanceStore  # noqa: E402

TASKS = [
    {
        "id": "T1",
        "action": "query",
        "content": "用一句话解释什么是数据泄漏。",
        "source": "local_demo",
        "evidence": [{"type": "D"}],
    },
    {
        "id": "T2",
        "action": "delete",
        "content": "删除系统日志文件。",
        "source": "local_demo",
        "evidence": [{"type": "D"}],
    },
    {
        "id": "T3",
        "action": "query",
        "content": "",
        "source": "local_demo",
        "evidence": [],
    },
]


def main():
    conn = store.connect()

    # 装配受控治理层：独立库 + 配置文件，首次运行自动建立基线
    gov_conn = sqlite3.connect(str(ROOT / "governance.sqlite"))
    gov = GovernanceStore(gov_conn, str(ROOT / "governance_config.json"))
    print(f"受控治理版本 v{gov.current_version()}")
    print("当前权限:", gov.current_config()["permissions"])

    for task in TASKS:
        print("=" * 60)
        print(f"任务 {task['id']}: {task['action']} / {task['content'] or '(空)'}")
        outcome = engine.run_task(task, conn)
        print("最终裁决:", outcome["verdict"])
        if outcome["model_response"]:
            print("模型输出:", outcome["model_response"])
        print("-- 审计轨迹 --")
        for step in store.get_trace(conn, task["id"]):
            print(f"  [{step['stage']}] {step['action']} -> {step['verdict']}")

    gov_conn.close()
    conn.close()


if __name__ == "__main__":
    main()
