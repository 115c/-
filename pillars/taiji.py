"""太极柱：动态平衡，按风险等级调节执行力度，不突破六机制底线。"""

# 风险越高，自动执行力度越低
_FORCE = {
    "S4": "auto",      # 轻微：自动处理
    "S3": "auto",      # 一般：自动处理
    "S2": "restrained",  # 严重：收紧，不自动执行
    "S1": "halt",      # 灾难：停止
}


def calibrate(task, gate_results):
    impact = next((g["detail"].get("risk") for g in gate_results if g["gate"] == "影响"), "S1")
    force = _FORCE.get(impact, "halt")
    return "calibrated", {"risk": impact, "force": force}
