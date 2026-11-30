"""变化柱：察势辨时，保留未知分支，不把单一趋势当必然。"""


def assess(task):
    action = task.get("action")
    # MVP：已知动作按常规情景处理，未知动作进入未知分支，不强行预测
    scenario = "known_path" if action else "unknown_branch"
    record = {"scenario": scenario, "alternatives_kept": scenario == "unknown_branch"}
    return "assessed", record
