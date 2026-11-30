"""认知柱：主张登记、证据核验、冲突识别与不确定性保留。

严格核验策略：
- 任务内容只是主张，不是证据。
- 证据条目默认未核验；调用方自报 verified/verification_status 不构成核验。
- 只有绑定当前主张和证据摘要、由注册表中有效 Ed25519 核验角色签发的凭证才计为已核验。
- 单人双角色凭证明确标记为 self-review，不冒充独立第三方复核。
- 六机制对没有独立复核证明的 S1/S2 高风险任务拒绝放行。
- 未配置可信核验者时 fail closed：basis_sufficient 永远不会因输入字段自报而变为 True。

核验者注册表由离线根管理员签名，并与独立部署锚点匹配。
应用只读取三个外部文件：trust_root.pub、trusted_evidence_registry.json、
trusted_evidence_registry.anchor.json；应用进程不持有任何核验者或根管理员私钥。
三个文件必须由部署管理员放置，并通过操作系统 ACL 对应用身份只读。
旧版未签名 trusted_evidence_keys.json 格式不再接受。
"""

from __future__ import annotations

import base64
import hashlib
import json
import time
from pathlib import Path
from typing import Any

from verifier_registry import (
    ROOT_PUBLIC_KEY_PATH as DEFAULT_ROOT_PUBLIC_KEY_PATH,
    REGISTRY_PATH as DEFAULT_TRUSTED_EVIDENCE_KEYS_PATH,
    ANCHOR_PATH as DEFAULT_TRUSTED_EVIDENCE_ANCHOR_PATH,
    load_registry as _load_signed_verifier_registry,
)

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
except Exception:  # 缺少密码学依赖时安全降级为无法核验
    InvalidSignature = Exception  # type: ignore[assignment]
    Ed25519PublicKey = None  # type: ignore[assignment]

TRUSTED_EVIDENCE_KEYS_PATH = DEFAULT_TRUSTED_EVIDENCE_KEYS_PATH
TRUSTED_EVIDENCE_ROOT_PUBLIC_KEY_PATH = DEFAULT_ROOT_PUBLIC_KEY_PATH
TRUSTED_EVIDENCE_REGISTRY_ANCHOR_PATH = DEFAULT_TRUSTED_EVIDENCE_ANCHOR_PATH
RECEIPT_VERSION = 1
MAX_RECEIPT_LIFETIME_SECONDS = 7 * 24 * 60 * 60
_FINGERPRINT_EXCLUDED_FIELDS = {
    "verification_receipt", "verified", "verification_status",
    "claimed_verified", "claimed_verification_status",
}


def canonical_json(value: Any) -> bytes:
    """稳定 JSON 编码；非 JSON 数据视为无效，不做隐式字符串化。"""
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def _sha256_json(value: Any) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


def _evidence_payload(evidence: dict) -> dict:
    return {k: v for k, v in evidence.items() if k not in _FINGERPRINT_EXCLUDED_FIELDS}


def evidence_digest(evidence: dict) -> str:
    """核验凭证绑定的证据摘要；签名字段和自报核验字段不参与摘要。"""
    return _sha256_json(_evidence_payload(evidence))


def claim_digest(proposition: str) -> str:
    """核验凭证绑定的主张摘要，采用精确文本，不做语义归一化。"""
    return _sha256_json({"proposition": proposition})


def _load_trusted_verifiers(path: Path | None = None) -> tuple[dict, str | None]:
    """只接受离线根管理员签名、且与独立锚点匹配的核验者注册表。"""
    verifiers, error, _metadata = _load_signed_verifier_registry(
        root_public_key_path=TRUSTED_EVIDENCE_ROOT_PUBLIC_KEY_PATH,
        registry_path=Path(path or TRUSTED_EVIDENCE_KEYS_PATH),
        anchor_path=TRUSTED_EVIDENCE_REGISTRY_ANCHOR_PATH,
    )
    return verifiers, error


def _verify_receipt(
    evidence: dict,
    proposition: str,
    trusted_verifiers: dict,
    now: int | None = None,
) -> tuple[bool, str]:
    receipt = evidence.get("verification_receipt")
    if not isinstance(receipt, dict):
        return False, "receipt_missing"

    required = {
        "version", "issuer", "key_id", "decision", "claim_sha256", "evidence_sha256",
        "issued_at", "expires_at", "signature",
    }
    if set(receipt) != required:
        return False, "receipt_schema_invalid"
    if type(receipt.get("version")) is not int or receipt.get("version") != RECEIPT_VERSION:
        return False, "receipt_version_unsupported"
    issuer = receipt.get("issuer")
    if not isinstance(issuer, str) or not issuer:
        return False, "receipt_issuer_invalid"
    if receipt.get("decision") != "supports":
        return False, "receipt_decision_not_supportive"
    if receipt.get("claim_sha256") != claim_digest(proposition):
        return False, "claim_digest_mismatch"
    try:
        if receipt.get("evidence_sha256") != evidence_digest(evidence):
            return False, "evidence_digest_mismatch"
    except (TypeError, ValueError):
        return False, "evidence_not_canonical_json"

    if (type(receipt.get("issued_at")) is not int
            or type(receipt.get("expires_at")) is not int):
        return False, "receipt_time_invalid"
    issued_at = receipt["issued_at"]
    expires_at = receipt["expires_at"]
    current = int(time.time() if now is None else now)
    if issued_at > current + 30 or expires_at <= current:
        return False, "receipt_not_current"
    if expires_at <= issued_at or expires_at - issued_at > MAX_RECEIPT_LIFETIME_SECONDS:
        return False, "receipt_lifetime_invalid"

    verifier = trusted_verifiers.get(issuer)
    if not isinstance(verifier, dict):
        return False, "issuer_not_trusted"
    if verifier.get("status") != "active":
        return False, "issuer_disabled"
    roles = verifier.get("roles")
    if not isinstance(roles, list) or "evidence_verifier" not in roles:
        return False, "issuer_role_not_authorized"
    identity = verifier.get("identity_verification")
    if verifier.get("identity_registration_validated_by_registry") is not True or not isinstance(identity, dict):
        return False, "issuer_identity_registration_invalid"
    evidence_types = verifier.get("evidence_types", [])
    if "*" not in evidence_types and evidence.get("type") not in evidence_types:
        return False, "issuer_evidence_scope_denied"
    key_id = receipt.get("key_id")
    if not isinstance(key_id, str) or not key_id:
        return False, "receipt_key_id_invalid"
    keys = verifier.get("keys")
    key_record = keys.get(key_id) if isinstance(keys, dict) else None
    if not isinstance(key_record, dict):
        return False, "issuer_key_not_trusted"
    if key_record.get("status") != "active":
        return False, "issuer_key_revoked_or_retired"
    if (type(key_record.get("not_before")) is not int
            or type(key_record.get("not_after")) is not int
            or not key_record["not_before"] <= current < key_record["not_after"]):
        return False, "issuer_key_not_current"
    if Ed25519PublicKey is None:
        return False, "cryptography_dependency_unavailable"

    try:
        public_key_bytes = base64.b64decode(key_record["public_key"], validate=True)
        signature = base64.b64decode(receipt["signature"], validate=True)
        public_key = Ed25519PublicKey.from_public_bytes(public_key_bytes)
        signed_payload = {k: v for k, v in receipt.items() if k != "signature"}
        public_key.verify(signature, canonical_json(signed_payload))
    except (KeyError, TypeError, ValueError, InvalidSignature):
        return False, "receipt_signature_invalid"
    except Exception:
        return False, "receipt_signature_invalid"
    if verifier.get("verification_class") == "single_operator_self_review":
        return True, "verified_by_single_operator_self_review"
    return True, "verified_by_registered_issuer_independence_not_proven"


def _valid_evidence_shape(item: dict) -> tuple[bool, str]:
    evidence_type = item.get("type")
    if not isinstance(evidence_type, str) or not evidence_type.strip():
        return False, "evidence_type_missing_or_invalid"
    source = item.get("source")
    if not isinstance(source, str) or not source.strip():
        return False, "evidence_source_missing_or_invalid"
    has_locator = any(
        isinstance(item.get(field), str) and item[field].strip()
        for field in ("uri", "reference", "document_id", "content_sha256")
    )
    has_structured_anchor = (
        isinstance(item.get("subject"), str) and bool(item["subject"].strip())
        and isinstance(item.get("predicate"), str) and bool(item["predicate"].strip())
        and "value" in item
    )
    if not (has_locator or has_structured_anchor):
        return False, "evidence_locator_missing"
    try:
        canonical_json(_evidence_payload(item))
    except (TypeError, ValueError):
        return False, "evidence_not_canonical_json"
    return True, "evidence_shape_valid"


def _detect_structured_conflicts(evidence_items: list[dict]) -> list[dict]:
    """只检测明确结构化的同 subject/predicate 异值，不声称理解自由文本矛盾。"""
    seen: dict[tuple[str, str], dict[str, Any]] = {}
    conflicts: list[dict] = []
    for index, item in enumerate(evidence_items):
        subject = item.get("subject")
        predicate = item.get("predicate")
        if not isinstance(subject, str) or not subject.strip():
            continue
        if not isinstance(predicate, str) or not predicate.strip() or "value" not in item:
            continue
        try:
            value_key = canonical_json(item["value"]).decode("utf-8")
        except (TypeError, ValueError):
            continue
        key = (subject, predicate)
        previous = seen.get(key)
        if previous is None:
            seen[key] = {"value_key": value_key, "value": item["value"], "indices": [index]}
        elif previous["value_key"] != value_key:
            conflicts.append({
                "subject": subject,
                "predicate": predicate,
                "evidence_indices": previous["indices"] + [index],
                "values": [previous["value"], item["value"]],
            })
        else:
            previous["indices"].append(index)
    return conflicts


def examine(task):
    """严格登记任务认知状态。默认不信任任何任务字段中的核验声明。"""
    if not isinstance(task, dict):
        task = {}
        invalid_task = True
    else:
        invalid_task = False

    raw_content = task.get("content", "")
    proposition = raw_content if isinstance(raw_content, str) else ""
    source = task.get("source", "unknown")
    if not isinstance(source, str) or not source.strip():
        source = "unknown"

    raw_evidence = task.get("evidence", [])
    if raw_evidence is None:
        raw_evidence = []
    if not isinstance(raw_evidence, (list, tuple)):
        evidence_candidates = []
        invalid_evidence_count = 1
        invalid_evidence = [{"index": None, "reason": "evidence_container_must_be_list"}]
    else:
        evidence_candidates = list(raw_evidence)
        invalid_evidence_count = 0
        invalid_evidence = []

    valid_evidence: list[dict] = []
    evidence_statuses: list[str] = []
    evidence_details: list[dict] = []
    evidence_types: list[str | None] = []
    self_attested_count = 0

    trusted_verifiers, trust_store_error = _load_trusted_verifiers()
    if trust_store_error is None and not trusted_verifiers:
        trust_store_error = "no_trusted_verifiers_configured"
    verification_errors: list[dict] = []
    if trust_store_error:
        verification_errors.append({"reason": trust_store_error})

    for index, item in enumerate(evidence_candidates):
        if not isinstance(item, dict):
            invalid_evidence_count += 1
            invalid_evidence.append({"index": index, "reason": "evidence_item_must_be_object"})
            continue
        shape_ok, shape_reason = _valid_evidence_shape(item)
        if not shape_ok:
            invalid_evidence_count += 1
            invalid_evidence.append({"index": index, "reason": shape_reason})
            continue
        evidence_type = item.get("type")

        valid_evidence.append(item)
        evidence_types.append(evidence_type)
        if item.get("verified") is True or item.get("verification_status") == "verified":
            self_attested_count += 1

        if proposition:
            verified, reason = _verify_receipt(item, proposition, trusted_verifiers)
        else:
            verified, reason = False, "claim_missing_or_invalid"
        issuer_record = None
        receipt = item.get("verification_receipt")
        if verified and isinstance(receipt, dict):
            issuer_record = trusted_verifiers.get(receipt.get("issuer"))
        verification_class = (
            issuer_record.get("verification_class", "registered_issuer_not_independence_proven")
            if isinstance(issuer_record, dict) else "unverified"
        )
        status = (
            "verified_self_review"
            if verified and verification_class == "single_operator_self_review"
            else "verified" if verified else "unverified"
        )
        evidence_statuses.append(status)
        evidence_details.append({
            "index": index,
            "type": evidence_type,
            "status": status,
            "verification_reason": reason,
            "verification_class": verification_class,
            "independent_review": bool(
                verified and verification_class == "independent_verifier"
            ),
            "caller_claimed_verified": item.get("verified") is True,
            "caller_claimed_status": item.get("verification_status"),
        })
        if not verified:
            verification_errors.append({"index": index, "reason": reason})

    conflicts = _detect_structured_conflicts(valid_evidence)
    accepted_statuses = {"verified", "verified_self_review"}
    all_evidence_verified = bool(valid_evidence) and len(evidence_statuses) == len(valid_evidence) and all(
        status in accepted_statuses for status in evidence_statuses
    )
    has_single_operator_review = any(
        detail.get("verification_class") == "single_operator_self_review"
        for detail in evidence_details
    )
    has_independent_review = bool(evidence_details) and all(
        detail.get("independent_review") is True for detail in evidence_details
    )
    basis_classification = (
        "single_operator_self_review" if has_single_operator_review
        else "independent_verifier" if all_evidence_verified and has_independent_review
        else "registered_issuer_independence_not_proven" if all_evidence_verified
        else "unverified_or_mixed"
    )
    basis_sufficient = (
        bool(proposition.strip())
        and not invalid_task
        and invalid_evidence_count == 0
        and all_evidence_verified
        and not conflicts
    )
    doubt = not basis_sufficient

    record = {
        "source": source,
        "proposition": proposition,
        "claim_status": "registered_unverified" if proposition.strip() else "missing",
        "evidence_count": len(valid_evidence),
        "evidence_types": evidence_types,
        "evidence_statuses": evidence_statuses,
        "evidence_details": evidence_details,
        "invalid_evidence_count": invalid_evidence_count,
        "invalid_evidence": invalid_evidence,
        "self_attested_count_ignored": self_attested_count,
        "verified_evidence_count": sum(1 for status in evidence_statuses if status in accepted_statuses),
        "independently_verified_evidence_count": sum(
            1 for detail in evidence_details if detail.get("independent_review") is True
        ),
        "basis_classification": basis_classification,
        "independent_review_satisfied": bool(
            all_evidence_verified and not has_single_operator_review
            and all(detail.get("independent_review") is True for detail in evidence_details)
        ),
        "conflicts": conflicts,
        "verification_errors": verification_errors,
        "verification_authority_available": bool(trusted_verifiers) if trust_store_error is None else False,
        "basis_sufficient": basis_sufficient,
        "doubt": doubt,
    }
    if not basis_sufficient:
        verdict = "insufficient_evidence"
    elif basis_classification == "single_operator_self_review":
        verdict = "self_reviewed_basis"
    else:
        verdict = "verified_basis"
    return verdict, record
