"""六机制决策柱：目标/条件/退路/影响/依据/收尾，整套使用、缺一不可。"""
from versioning import GovernanceStore, GovernanceError
from pillars import cognition


def _resolve_governance(governance_store):
    """只接受受控 GovernanceStore 句柄；缺失或裸配置均拒绝。"""
    if not isinstance(governance_store, GovernanceStore):
        raise GovernanceError(
            "缺少受控 GovernanceStore 句柄或传入了裸配置；按拒绝优先处理")
    config = governance_store.current_config()
    if not isinstance(config, dict):
        raise GovernanceError("受控治理配置格式无效")
    permissions = config.get("permissions")
    risk_levels = config.get("risk_levels")
    if not isinstance(permissions, dict) or not isinstance(risk_levels, dict):
        raise GovernanceError("受控治理配置缺少权限表或风险表")
    return permissions, risk_levels


def _gate_goal(task, permissions):
    action = task.get("action") if isinstance(task, dict) else None
    known = isinstance(action, str) and bool(action) and action in permissions
    return known, "目标明确" if known else f"未识别动作: {action}", {}


def _gate_condition(task, permissions):
    action = task.get("action") if isinstance(task, dict) else None
    value = permissions.get(action) if isinstance(action, str) else None
    valid = type(value) is bool
    allowed = valid and value is True
    reason = (
        f"受控权限判定 {action} = True"
        if allowed else
        f"权限缺失、类型无效或未授权: {action}"
    )
    return allowed, reason, {
        "permission": value,
        "permission_type_valid": valid,
    }


def _gate_fallback(task):
    # MVP：默认安全退路是拒绝并留痕，不产生不可逆动作
    return True, "已具备安全退路：拒绝即停并记录", {"fallback": "deny_and_log"}


def _gate_impact(task, risk_levels):
    action = task.get("action") if isinstance(task, dict) else None
    level = risk_levels.get(action) if isinstance(action, str) else None
    valid = isinstance(level, str) and level in {"S1", "S2", "S3", "S4"}
    return (
        valid,
        f"风险分级 {level}" if valid else "风险等级缺失或无效，拒绝执行",
        {
            "risk": level if valid else "UNKNOWN",
            "configured_risk": level,
            "risk_valid": valid,
        },
    )


def _gate_basis(task, cognition_record, risk_levels):
    # 不信任调用方传入的 basis_sufficient 布尔值；依据门按原始任务重新验签。
    # 这样即使外部调用者伪造 cognition_record，也不能绕过证据核验。
    verdict, verified_record = cognition.examine(task)
    ok = verdict in {"verified_basis", "self_reviewed_basis"} and verified_record.get("basis_sufficient") is True
    risk = risk_levels.get(task.get("action"), "S1")
    basis_classification = verified_record.get("basis_classification", "unverified_or_mixed")
    independent_review_satisfied = verified_record.get("independent_review_satisfied") is True
    if ok and risk in {"S1", "S2"} and not independent_review_satisfied:
        ok = False
        reason = "当前核验记录不具备独立复核证明，不能用于高风险任务"
    elif ok and basis_classification == "single_operator_self_review":
        reason = "单人自核验通过；不构成独立第三方复核，仅限低风险流程"
    elif ok and independent_review_satisfied:
        reason = "独立核验者凭证通过；独立复核条件满足"
    elif ok:
        reason = "注册核验凭证通过；独立性尚需按身份来源另行确认"
    else:
        reason = "依据未通过严格核验"
    detail = {
        "doubt": verified_record.get("doubt", True),
        "evidence_count": verified_record.get("evidence_count", 0),
        "verified_evidence_count": verified_record.get("verified_evidence_count", 0),
        "invalid_evidence_count": verified_record.get("invalid_evidence_count", 0),
        "conflict_count": len(verified_record.get("conflicts", [])),
        "verification_errors": verified_record.get("verification_errors", []),
        "basis_classification": basis_classification,
        "independent_review_satisfied": verified_record.get("independent_review_satisfied", False),
        "risk": risk,
        "single_operator_high_risk_block": (
            not independent_review_satisfied and risk in {"S1", "S2"}
        ),
    }
    return ok, reason, detail


def _gate_closeout(task):
    # 此处只声明审计要求；真正的完整性验证由引擎在返回前执行。
    return True, "调度层必须在返回前验证完整审计链", {
        "closeout": "engine_audit_verification_required",
        "verified_here": False,
    }


def review(task, cognition_record, governance_store):
    permissions, risk_levels = _resolve_governance(governance_store)
    ordered = [
        ("目标", _gate_goal(task, permissions)),
        ("条件", _gate_condition(task, permissions)),
        ("退路", _gate_fallback(task)),
        ("影响", _gate_impact(task, risk_levels)),
        ("依据", _gate_basis(task, cognition_record, risk_levels)),
        ("收尾", _gate_closeout(task)),
    ]
    results = []
    allowed = True
    for name, (passed, reason, detail) in ordered:
        results.append({"gate": name, "passed": passed,
                        "reason": reason, "detail": detail})
        if not passed:
            allowed = False
    return allowed, results
