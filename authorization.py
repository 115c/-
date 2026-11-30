"""Ed25519 外部授权凭证验证。

私钥必须由独立授权者持有，不能放入模型进程或治理配置库。
信任库只保存公钥及其角色。信任库部署/ACL 是工程信任根的一部分。
"""
import base64
import json
import os
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

TRUST_STORE_PATH = Path.home() / ".five_pillars" / "trusted_keys.json"


class AuthorizationError(ValueError):
    pass


def canonical_json(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def load_trust_store(path=None):
    path = Path(path or TRUST_STORE_PATH)
    if not path.exists():
        raise AuthorizationError(
            f"外部授权信任库不存在：{path}；系统按拒绝优先处理")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        principals = data["principals"]
        if not isinstance(principals, dict):
            raise ValueError("principals must be an object")
        return principals
    except Exception as exc:
        raise AuthorizationError("外部授权信任库格式无效") from exc


def verify_token(token, role, action, subject, trust_store_path=None, now=None):
    if not isinstance(token, dict) or set(token) != {"payload", "signature"}:
        raise AuthorizationError("必须提供完整的签名授权凭证")
    if not isinstance(token["signature"], str):
        raise AuthorizationError("授权签名格式无效")
    payload = token["payload"]
    required = {"principal", "role", "action", "subject", "issued_at",
                "expires_at", "nonce"}
    if not isinstance(payload, dict) or set(payload) != required:
        raise AuthorizationError("授权凭证字段不完整或包含未定义字段")
    if payload["role"] != role or payload["action"] != action:
        raise AuthorizationError("授权凭证角色或动作不匹配")
    if payload["subject"] != str(subject):
        raise AuthorizationError("授权凭证未绑定当前提案/目标")
    principal = payload["principal"]
    if not isinstance(principal, str) or not principal:
        raise AuthorizationError("授权主体无效")
    nonce = payload["nonce"]
    if not isinstance(nonce, str) or len(nonce) < 16 or len(nonce) > 128:
        raise AuthorizationError("授权 nonce 无效")

    current = int(time.time() if now is None else now)
    try:
        issued = int(payload["issued_at"])
        expires = int(payload["expires_at"])
    except (TypeError, ValueError) as exc:
        raise AuthorizationError("授权时间字段无效") from exc
    if issued > current + 30 or expires < current or expires <= issued:
        raise AuthorizationError("授权凭证尚未生效或已过期")
    if expires - issued > 600:
        raise AuthorizationError("授权凭证有效期超过 10 分钟上限")

    principals = load_trust_store(trust_store_path)
    record = principals.get(principal)
    if not isinstance(record, dict):
        raise AuthorizationError("授权主体不在外部信任库中")
    roles = record.get("roles", [])
    if role not in roles:
        raise AuthorizationError("该主体未获授此类授权角色")
    try:
        public_bytes = base64.b64decode(record["public_key"], validate=True)
        signature = base64.b64decode(token["signature"], validate=True)
        Ed25519PublicKey.from_public_bytes(public_bytes).verify(
            signature, canonical_json(payload))
    except (KeyError, TypeError, ValueError, InvalidSignature) as exc:
        raise AuthorizationError("授权签名无效") from exc
    return payload
