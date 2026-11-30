"""独立核验者信任注册表验证。

应用进程只读验证由离线根管理员签名的注册表与独立锚点；不生成、不保存任何生产私钥。
根公钥、注册表、锚点均应由部署管理员放置，并通过操作系统 ACL 对应用身份只读。
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
import time
from pathlib import Path
from typing import Any

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
except Exception:  # pragma: no cover - fail closed when dependency is absent
    InvalidSignature = Exception  # type: ignore[assignment]
    Ed25519PublicKey = None  # type: ignore[assignment]

REGISTRY_VERSION = 1
SINGLE_OPERATOR_REGISTRY_VERSION = 2
INDEPENDENT_REGISTRY_VERSION = 3
REGISTRY_ID = "five-pillars-evidence-verifier-registry"
MAX_REGISTRY_LIFETIME_SECONDS = 366 * 24 * 60 * 60
MAX_ANCHOR_AGE_SECONDS = 366 * 24 * 60 * 60
ROOT_PUBLIC_KEY_PATH = Path.home() / ".five_pillars" / "trust_root.pub"
REGISTRY_PATH = Path.home() / ".five_pillars" / "trusted_evidence_registry.json"
ANCHOR_PATH = Path.home() / ".five_pillars" / "trusted_evidence_registry.anchor.json"


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def _assert_trust_file_safe(path: Path) -> None:
    if not path.exists():
        raise FileNotFoundError(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError("trust_file_not_regular")
    if os.name == "posix":
        mode = path.stat().st_mode
        if mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise ValueError("trust_file_group_or_world_writable")


def _read_json(path: Path) -> dict:
    _assert_trust_file_safe(path)
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("trust_file_not_object")
    return data


def _decode_root_public_key(path: Path) -> bytes:
    _assert_trust_file_safe(path)
    raw = base64.b64decode(path.read_text(encoding="ascii").strip(), validate=True)
    if len(raw) != 32:
        raise ValueError("root_public_key_length_invalid")
    return raw


def verifier_key_id(public_key_bytes: bytes) -> str:
    if len(public_key_bytes) != 32:
        raise ValueError("verifier_public_key_length_invalid")
    return hashlib.sha256(public_key_bytes).hexdigest()[:24]


def _verify_signature(public_key_bytes: bytes, payload: dict, signature_b64: str) -> bool:
    if Ed25519PublicKey is None:
        return False
    try:
        signature = base64.b64decode(signature_b64, validate=True)
        Ed25519PublicKey.from_public_bytes(public_key_bytes).verify(
            signature, canonical_json(payload))
        return True
    except (KeyError, TypeError, ValueError, InvalidSignature):
        return False
    except Exception:
        return False


def _validate_verifier_records(
    verifiers: Any,
    now: int,
    *,
    registry_version: int = REGISTRY_VERSION,
    root_admin: dict | None = None,
    root_public_bytes: bytes | None = None,
) -> tuple[dict, str | None]:
    if not isinstance(verifiers, dict):
        return {}, "verifier_registry_entries_invalid"
    if not verifiers:
        return {}, None  # 允许签署空注册表作为紧急全体撤销；加载端仍会 fail closed。
    normalized: dict = {}
    for issuer, record in verifiers.items():
        if not isinstance(issuer, str) or not issuer.strip() or not isinstance(record, dict):
            return {}, "verifier_record_invalid"
        if registry_version in {REGISTRY_VERSION, INDEPENDENT_REGISTRY_VERSION}:
            if set(record) != {"status", "roles", "identity_verification", "evidence_types", "keys"}:
                return {}, "verifier_record_schema_invalid"
            trust_mode = (
                "independent_verifier"
                if registry_version == INDEPENDENT_REGISTRY_VERSION
                else "registered_issuer"
            )
        elif registry_version == SINGLE_OPERATOR_REGISTRY_VERSION:
            if set(record) != {
                "status", "roles", "trust_mode", "identity_verification", "evidence_types", "keys"
            }:
                return {}, "verifier_record_schema_invalid"
            trust_mode = record.get("trust_mode")
            if trust_mode != "single_operator_dual_role":
                return {}, "single_operator_trust_mode_invalid"
            if not isinstance(root_admin, dict) or set(root_admin) != {
                "role_id", "principal_id", "identity_assurance"
            }:
                return {}, "root_admin_record_invalid"
            if (not isinstance(root_admin.get("role_id"), str) or not root_admin["role_id"].strip()
                    or not isinstance(root_admin.get("principal_id"), str) or not root_admin["principal_id"].strip()
                    or root_admin.get("identity_assurance") != "self_declared"):
                return {}, "root_admin_record_invalid"
        else:
            return {}, "registry_version_unsupported"
        if record.get("status") not in {"active", "revoked", "suspended"}:
            return {}, "verifier_status_invalid"
        roles = record.get("roles")
        if not isinstance(roles, list) or any(not isinstance(x, str) for x in roles):
            return {}, "verifier_roles_invalid"
        identity = record.get("identity_verification")
        if not isinstance(identity, dict):
            return {}, "verifier_identity_record_invalid"
        if registry_version == REGISTRY_VERSION:
            if set(identity) != {"method", "record_ref", "approved_by", "approved_at"}:
                return {}, "verifier_identity_record_invalid"
            if identity.get("method") not in {
                "in_person", "organization_directory", "video_call", "qualified_third_party"
            }:
                return {}, "verifier_identity_method_invalid"
            if any(not isinstance(identity.get(k), str) or not identity[k].strip()
                   for k in ("record_ref", "approved_by")):
                return {}, "verifier_identity_record_incomplete"
            if identity.get("approved_by") == issuer:
                return {}, "verifier_identity_self_approval_forbidden"
            verification_class = "registered_issuer_not_independence_proven"
            principal_id = None
            independence_status = "not_established"
        elif registry_version == INDEPENDENT_REGISTRY_VERSION:
            expected_identity_fields = {
                "method", "record_ref", "approved_by", "approved_at",
                "principal_id", "approved_by_principal_id", "independence_status",
            }
            if set(identity) != expected_identity_fields:
                return {}, "verifier_identity_record_invalid"
            if identity.get("method") not in {
                "in_person", "organization_directory", "video_call", "qualified_third_party"
            }:
                return {}, "verifier_identity_method_invalid"
            string_fields = (
                "record_ref", "approved_by", "principal_id", "approved_by_principal_id",
            )
            if any(not isinstance(identity.get(k), str) or not identity[k].strip()
                   for k in string_fields):
                return {}, "verifier_identity_record_incomplete"
            if identity.get("approved_by") == issuer:
                return {}, "verifier_identity_self_approval_forbidden"
            if identity["principal_id"] == identity["approved_by_principal_id"]:
                return {}, "verifier_identity_independence_not_established"
            if identity.get("independence_status") != "independent":
                return {}, "verifier_identity_independence_not_established"
            verification_class = "independent_verifier"
            principal_id = identity["principal_id"]
            independence_status = "independent"
        else:
            expected_identity_fields = {
                "method", "record_ref", "approved_by", "approved_at", "principal_id",
                "root_admin_role_id", "verifier_role_id", "independence_status",
            }
            if set(identity) != expected_identity_fields:
                return {}, "verifier_identity_record_invalid"
            if identity.get("method") != "self_attested_single_operator":
                return {}, "single_operator_identity_method_invalid"
            string_fields = (
                "record_ref", "approved_by", "principal_id", "root_admin_role_id",
                "verifier_role_id",
            )
            if any(not isinstance(identity.get(k), str) or not identity[k].strip()
                   for k in string_fields):
                return {}, "verifier_identity_record_incomplete"
            if (identity["principal_id"] != root_admin["principal_id"]
                    or identity["root_admin_role_id"] != root_admin["role_id"]
                    or identity["approved_by"] != root_admin["role_id"]
                    or identity["verifier_role_id"] != issuer
                    or identity["root_admin_role_id"] == identity["verifier_role_id"]
                    or identity.get("independence_status") != "not_independent_self_review"):
                return {}, "single_operator_role_binding_invalid"
            verification_class = "single_operator_self_review"
            principal_id = identity["principal_id"]
            independence_status = "not_independent_self_review"
        if type(identity.get("approved_at")) is not int or identity["approved_at"] > now + 30:
            return {}, "verifier_identity_approval_time_invalid"
        evidence_types = record.get("evidence_types")
        if (not isinstance(evidence_types, list) or not evidence_types
                or any(not isinstance(x, str) or not x.strip() for x in evidence_types)):
            return {}, "verifier_evidence_scope_invalid"
        keys = record.get("keys")
        if not isinstance(keys, dict) or not keys:
            return {}, "verifier_keys_missing"
        normalized_keys = {}
        for key_id, key_record in keys.items():
            if not isinstance(key_id, str) or not isinstance(key_record, dict):
                return {}, "verifier_key_record_invalid"
            if set(key_record) != {"public_key", "status", "not_before", "not_after"}:
                return {}, "verifier_key_record_schema_invalid"
            if key_record.get("status") not in {"active", "revoked", "retired"}:
                return {}, "verifier_key_status_invalid"
            if (type(key_record.get("not_before")) is not int
                    or type(key_record.get("not_after")) is not int
                    or key_record["not_after"] <= key_record["not_before"]
                    or key_record["not_after"] - key_record["not_before"] > 3 * 366 * 24 * 60 * 60):
                return {}, "verifier_key_validity_invalid"
            try:
                public_bytes = base64.b64decode(key_record["public_key"], validate=True)
            except Exception:
                return {}, "verifier_public_key_encoding_invalid"
            if registry_version in {SINGLE_OPERATOR_REGISTRY_VERSION, INDEPENDENT_REGISTRY_VERSION}:
                if len(public_bytes) != 32:
                    return {}, "verifier_public_key_length_invalid"
                if root_public_bytes is None or public_bytes == root_public_bytes:
                    return {}, "root_and_verifier_keys_must_be_distinct"
            if verifier_key_id(public_bytes) != key_id:
                return {}, "verifier_key_id_mismatch"
            normalized_keys[key_id] = dict(key_record)
        normalized[issuer] = {
            **record,
            # This means the root-signed registration record passed schema validation;
            # it does not claim that a person's real-world identity was independently verified.
            "identity_registration_validated_by_registry": True,
            "verification_class": verification_class,
            "principal_id": principal_id,
            "independence_status": independence_status,
            "keys": normalized_keys,
        }
    return normalized, None


def load_registry(
    root_public_key_path: Path | None = None,
    registry_path: Path | None = None,
    anchor_path: Path | None = None,
    now: int | None = None,
) -> tuple[dict, str | None, dict]:
    """验证根签名、注册表签名、独立锚点和核验者身份登记；失败时返回空名单。"""
    root_path = Path(root_public_key_path or ROOT_PUBLIC_KEY_PATH)
    reg_path = Path(registry_path or REGISTRY_PATH)
    anch_path = Path(anchor_path or ANCHOR_PATH)
    current = int(time.time() if now is None else now)
    try:
        root_bytes = _decode_root_public_key(root_path)
        registry = _read_json(reg_path)
        anchor = _read_json(anch_path)
    except FileNotFoundError:
        return {}, "verifier_trust_material_missing", {}
    except Exception as exc:
        reason = str(exc) if str(exc) else "verifier_trust_material_invalid"
        return {}, reason, {}

    registry_version = registry.get("registry_version")
    registry_fields = {
        "registry_version", "registry_id", "sequence", "issued_at",
        "expires_at", "verifiers", "signature"
    }
    if registry_version == SINGLE_OPERATOR_REGISTRY_VERSION:
        registry_fields = registry_fields | {"root_admin"}
    if set(registry) != registry_fields:
        return {}, "registry_schema_invalid", {}
    if registry_version not in {
        REGISTRY_VERSION, SINGLE_OPERATOR_REGISTRY_VERSION, INDEPENDENT_REGISTRY_VERSION
    }:
        return {}, "registry_version_unsupported", {}
    if registry.get("registry_id") != REGISTRY_ID:
        return {}, "registry_id_invalid", {}
    if (type(registry.get("sequence")) is not int or registry["sequence"] < 1
            or type(registry.get("issued_at")) is not int
            or type(registry.get("expires_at")) is not int):
        return {}, "registry_metadata_invalid", {}
    if registry["issued_at"] > current + 30 or registry["expires_at"] <= current:
        return {}, "registry_not_current", {}
    if (registry["expires_at"] <= registry["issued_at"]
            or registry["expires_at"] - registry["issued_at"] > MAX_REGISTRY_LIFETIME_SECONDS):
        return {}, "registry_lifetime_invalid", {}
    registry_payload = {k: v for k, v in registry.items() if k != "signature"}
    if not isinstance(registry.get("signature"), str) or not _verify_signature(
        root_bytes, registry_payload, registry["signature"]
    ):
        return {}, "registry_root_signature_invalid", {}

    anchor_fields = {"registry_id", "sequence", "registry_sha256", "issued_at", "signature"}
    if set(anchor) != anchor_fields:
        return {}, "registry_anchor_schema_invalid", {}
    if anchor.get("registry_id") != REGISTRY_ID:
        return {}, "registry_anchor_id_invalid", {}
    if (type(anchor.get("sequence")) is not int or type(anchor.get("issued_at")) is not int
            or anchor["issued_at"] > current + 30
            or current - anchor["issued_at"] > MAX_ANCHOR_AGE_SECONDS):
        return {}, "registry_anchor_time_or_sequence_invalid", {}
    anchor_payload = {k: v for k, v in anchor.items() if k != "signature"}
    if not isinstance(anchor.get("signature"), str) or not _verify_signature(
        root_bytes, anchor_payload, anchor["signature"]
    ):
        return {}, "registry_anchor_signature_invalid", {}
    registry_hash = hashlib.sha256(canonical_json(registry)).hexdigest()
    if (anchor["sequence"] != registry["sequence"]
            or anchor.get("registry_sha256") != registry_hash):
        return {}, "registry_anchor_mismatch", {}

    root_admin = registry.get("root_admin") if registry_version == SINGLE_OPERATOR_REGISTRY_VERSION else None
    verifiers, error = _validate_verifier_records(
        registry.get("verifiers"), current,
        registry_version=registry_version,
        root_admin=root_admin,
        root_public_bytes=root_bytes,
    )
    if error:
        return {}, error, {"registry_sequence": registry["sequence"],
                           "registry_sha256": registry_hash}
    active = {
        issuer: record for issuer, record in verifiers.items()
        if record.get("status") == "active"
        and "evidence_verifier" in record.get("roles", [])
        and any(k.get("status") == "active" and k.get("not_before", current + 1) <= current < k.get("not_after", 0)
                for k in record.get("keys", {}).values())
    }
    if not active:
        return {}, "no_active_evidence_verifiers", {
            "registry_sequence": registry["sequence"], "registry_sha256": registry_hash
        }
    return active, None, {
        "registry_sequence": registry["sequence"],
        "registry_sha256": registry_hash,
        "root_fingerprint": hashlib.sha256(root_bytes).hexdigest(),
        "active_verifier_count": len(active),
        "registry_version": registry_version,
        "trust_mode": (
            "single_operator_dual_role" if registry_version == SINGLE_OPERATOR_REGISTRY_VERSION
            else "independent_verifier" if registry_version == INDEPENDENT_REGISTRY_VERSION
            else "registered_issuer"
        ),
        "root_admin_role_id": root_admin.get("role_id") if isinstance(root_admin, dict) else None,
        "operator_principal_id": root_admin.get("principal_id") if isinstance(root_admin, dict) else None,
        "independence_status": (
            "not_independent_self_review" if registry_version == SINGLE_OPERATOR_REGISTRY_VERSION
            else "independent" if registry_version == INDEPENDENT_REGISTRY_VERSION
            else "not_established"
        ),
    }
