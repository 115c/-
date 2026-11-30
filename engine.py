"""五柱调度引擎：治理程序串联五柱与本地模型，权限由代码硬执行。"""
import sqlite3

import llm
import store
from config import (
    LLM_ACTOR, GOVERNANCE_DB_PATH, GOVERNANCE_CONFIG_PATH,
)
from pillars import change, cognition, decision, evolution, taiji
from versioning import GovernanceStore


def run_task(task, conn):
    # 治理配置由引擎从固定受控存储读取，不接受调用方传入 dict 或 store 句柄。
    governance_conn = sqlite3.connect(str(GOVERNANCE_DB_PATH))
    try:
        governance_store = GovernanceStore(
            governance_conn, str(GOVERNANCE_CONFIG_PATH), initialize=False)
        return _run_task_with_governance(task, conn, governance_store)
    finally:
        governance_conn.close()


def _run_task_with_governance(task, conn, governance_store):
    tid = task["id"]

    # 1. 认知柱：登记来源与证据
    c_verdict, c_record = cognition.examine(task)
    store.log(conn, tid, "认知柱", "program", "examine", c_verdict, c_record)

    # 2. 变化柱：察势，保留未知分支
    h_verdict, h_record = change.assess(task)
    store.log(conn, tid, "变化柱", "program", "assess", h_verdict, h_record)

    # 3. 六机制：确定性硬门（权限/风险由受控治理配置驱动）
    allowed, gates = decision.review(task, c_record, governance_store)
    for g in gates:
        store.log(conn, tid, "六机制", "program", g["gate"],
                  "pass" if g["passed"] else "block", g)

    model_response = None

    if not allowed:
        verdict = "denied"
    else:
        # 4. 太极柱：定力度
        t_verdict, t_record = taiji.calibrate(task, gates)
        store.log(conn, tid, "太极柱", "program", "calibrate", t_verdict, t_record)

        if t_record["force"] == "auto":
            model_response = llm.generate(task["content"])
            store.log(conn, tid, "本地模型", LLM_ACTOR, "generate", "ok",
                      {"response": model_response})
            verdict = "completed"
        else:
            verdict = "needs_manual" if t_record["force"] == "restrained" else "halted"
            store.log(conn, tid, "太极柱", "program", "force_control", verdict, t_record)

    # 5. 演化柱：复盘，确认可回退
    outcome = {"verdict": verdict, "model_response": model_response}
    e_verdict, e_record = evolution.review_cycle(task, outcome)
    store.log(conn, tid, "演化柱", "program", "review", e_verdict, e_record)

    # 最终完整性校验失败时，不向调用方报告正常完成。
    store.verify_audit_log(conn)

    return outcome
