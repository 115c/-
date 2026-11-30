"""演化柱：复盘验效，标记可回退性；未经授权不改根本规则。"""


def review_cycle(task, outcome):
    record = {
        "final_verdict": outcome.get("verdict"),
        "model_used": outcome.get("model_response") is not None,
        "reversible": True,   # MVP 不产生不可逆副作用，审计可回溯
        "rules_modified": False,
    }
    return "reviewed", record
