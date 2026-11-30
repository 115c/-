#!/usr/bin/env python3
"""离线核验者注册表管理员工具。

仅应在受控管理员设备/离线环境运行。应用运行目录不得持有任何私钥。
independent 模式的现实身份核验须在线下完成；single_operator_dual_role 模式仅记录同一操作者的自我声明，不能冒充独立身份核验。
"""
from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import json
import os
import sys
import time
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from verifier_registry import (  # noqa: E402
    REGISTRY_ID, REGISTRY_VERSION, SINGLE_OPERATOR_REGISTRY_VERSION,
    INDEPENDENT_REGISTRY_VERSION, canonical_json, verifier_key_id,
    _validate_verifier_records, load_registry,
)


def _new_private_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def _password(confirm: bool = False) -> bytes:
    first = getpass.getpass("设置私钥加密口令（至少 14 个字符）: ")
    if len(first) < 14:
        raise SystemExit("口令过短；至少需要 14 个字符。")
    if confirm:
        second = getpass.getpass("再次输入口令: ")
        if first != second:
            raise SystemExit("两次口令不一致。")
    return first.encode("utf-8")


def _write_private_key(key: Ed25519PrivateKey, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        raise SystemExit(f"拒绝覆盖已有私钥文件：{path}")
    password = _password(confirm=True)
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(password),
    )
    path.write_bytes(pem)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass  # Windows ACL 需由管理员另行配置


def _write_public_key(key: Ed25519PrivateKey, path: Path) -> bytes:
    public = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        raise SystemExit(f"拒绝覆盖已有公钥文件：{path}")
    path.write_text(base64.b64encode(public).decode("ascii") + "\n", encoding="ascii")
    return public


def cmd_generate_key(args, label: str) -> None:
    private_path = Path(args.private_key).expanduser().resolve()
    public_path = Path(args.public_key).expanduser().resolve()
    if private_path == public_path:
        raise SystemExit("私钥与公钥必须写入不同文件。")
    key = _new_private_key()
    _write_private_key(key, private_path)
    public = _write_public_key(key, public_path)
    print(f"{label} 私钥：{private_path}")
    print(f"{label} 公钥：{public_path}")
    print(f"SHA256 指纹：{hashlib.sha256(public).hexdigest()}")
    if label == "核验者":
        print(f"key_id：{verifier_key_id(public)}")
    print("注意：私钥只由对应角色控制并分开保管，绝不复制到五柱应用目录。")


def _load_encrypted_private(path: Path) -> Ed25519PrivateKey:
    password = getpass.getpass(f"输入私钥口令（{path}）: ").encode("utf-8")
    try:
        key = serialization.load_pem_private_key(path.read_bytes(), password=password)
    except Exception as exc:
        raise SystemExit("无法解密私钥；口令错误或文件无效。") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise SystemExit("指定文件不是 Ed25519 私钥。")
    return key


def cmd_sign_registry(args) -> None:
    root_private = _load_encrypted_private(Path(args.root_private_key).expanduser())
    root_public = root_private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    if not args.root_public_key:
        raise SystemExit("必须提供 --root-public-key，以确认签名私钥对应已固定的根公钥。")
    root_public_path = Path(args.root_public_key).expanduser().resolve()
    pinned = base64.b64decode(root_public_path.read_text(encoding="ascii").strip(), validate=True)
    if pinned != root_public:
        raise SystemExit("根公钥与根私钥不匹配；拒绝签发。")

    if args.sequence > 1:
        if not args.previous_registry or not args.previous_anchor:
            raise SystemExit("sequence > 1 时必须提供 --previous-registry 和 --previous-anchor。")
        _previous, previous_error, previous_meta = load_registry(
            root_public_path,
            Path(args.previous_registry).expanduser(),
            Path(args.previous_anchor).expanduser(),
        )
        if previous_error and previous_error != "no_active_evidence_verifiers":
            raise SystemExit(f"现有注册表未通过验证，拒绝更新：{previous_error}")
        if args.sequence <= previous_meta.get("registry_sequence", 0):
            raise SystemExit("新 sequence 必须严格大于已部署注册表 sequence。")
    elif args.previous_registry or args.previous_anchor:
        raise SystemExit("sequence=1 不应提供旧注册表参数。")

    source = json.loads(Path(args.verifiers_json).expanduser().read_text(encoding="utf-8"))
    verifiers = source.get("verifiers") if isinstance(source, dict) and "verifiers" in source else source
    now = int(time.time())
    trust_mode = getattr(args, "trust_mode", "registered_issuer")
    root_admin = None
    registry_version = REGISTRY_VERSION
    if trust_mode == "single_operator_dual_role":
        root_role_id = getattr(args, "root_admin_role_id", None)
        principal_id = getattr(args, "operator_principal_id", None)
        declaration_ref = getattr(args, "operator_declaration_ref", None)
        if not all(isinstance(x, str) and x.strip() for x in
                   (root_role_id, principal_id, declaration_ref)):
            raise SystemExit(
                "单人双角色模式必须提供 --root-admin-role-id、"
                "--operator-principal-id 和 --operator-declaration-ref。"
            )
        if not isinstance(verifiers, dict) or not verifiers:
            raise SystemExit("单人双角色模式必须至少登记一个核验者角色。")
        if root_role_id in verifiers:
            raise SystemExit("根管理员角色 ID 与核验者角色 ID 必须不同。")
        root_admin = {
            "role_id": root_role_id,
            "principal_id": principal_id,
            "identity_assurance": "self_declared",
        }
        for verifier_role_id, record in verifiers.items():
            if not isinstance(record, dict) or "identity_verification" in record or "trust_mode" in record:
                raise SystemExit("单人双角色模板只填写 status/roles/evidence_types/keys，不得自填身份等级。")
            record["trust_mode"] = "single_operator_dual_role"
            record["identity_verification"] = {
                "method": "self_attested_single_operator",
                "record_ref": declaration_ref,
                "approved_by": root_role_id,
                "approved_at": now,
                "principal_id": principal_id,
                "root_admin_role_id": root_role_id,
                "verifier_role_id": verifier_role_id,
                "independence_status": "not_independent_self_review",
            }
        registry_version = SINGLE_OPERATOR_REGISTRY_VERSION
    elif trust_mode == "independent_verifier":
        registry_version = INDEPENDENT_REGISTRY_VERSION
        if not isinstance(verifiers, dict) or not verifiers:
            raise SystemExit("独立核验者模式必须至少登记一个核验者。")
        # v3 identity_verification 必须由离线管理员根据真实身份核验结果填写；
        # _validate_verifier_records 会检查核验者 principal 与批准者 principal 不同。
    elif trust_mode != "registered_issuer":
        raise SystemExit("不支持的 trust mode。")

    checked, error = _validate_verifier_records(
        verifiers, now,
        registry_version=registry_version,
        root_admin=root_admin,
        root_public_bytes=root_public,
    )
    if error:
        raise SystemExit(f"核验者注册信息未通过结构检查：{error}")
    registry_payload = {
        "registry_version": registry_version,
        "registry_id": REGISTRY_ID,
        "sequence": args.sequence,
        "issued_at": now,
        "expires_at": now + args.valid_days * 86400,
        "verifiers": verifiers,
    }
    if root_admin is not None:
        registry_payload["root_admin"] = root_admin
    registry = {
        **registry_payload,
        "signature": base64.b64encode(root_private.sign(canonical_json(registry_payload))).decode("ascii"),
    }
    registry_hash = hashlib.sha256(canonical_json(registry)).hexdigest()
    anchor_payload = {
        "registry_id": REGISTRY_ID,
        "sequence": args.sequence,
        "registry_sha256": registry_hash,
        "issued_at": now,
    }
    anchor = {
        **anchor_payload,
        "signature": base64.b64encode(root_private.sign(canonical_json(anchor_payload))).decode("ascii"),
    }
    registry_out = Path(args.registry_out).expanduser().resolve()
    anchor_out = Path(args.anchor_out).expanduser().resolve()
    if registry_out.exists() or anchor_out.exists():
        raise SystemExit("拒绝覆盖已有注册表或锚点文件；请使用新目录或先完成受控备份。")
    registry_out.parent.mkdir(parents=True, exist_ok=True)
    anchor_out.parent.mkdir(parents=True, exist_ok=True)
    registry_out.write_text(json.dumps(registry, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    anchor_out.write_text(json.dumps(anchor, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"注册表：{registry_out}")
    print(f"独立锚点：{anchor_out}")
    print(f"sequence：{args.sequence}")
    print(f"registry SHA256：{registry_hash}")
    if trust_mode == "single_operator_dual_role":
        print("信任模式：single_operator_dual_role")
        print("核验分类：single_operator_self_review（非独立第三方复核）")
        print("注意：根管理员与核验者是同一 principal 的不同角色，不能声称双人独立制衡。")
    elif trust_mode == "independent_verifier":
        print("信任模式：independent_verifier")
        print("核验分类：independent_verifier（由离线管理员签名确认的独立身份登记）")
        print("注意：软件验证签名和身份主体分离声明；现实身份真实性仍取决于线下核验流程。")
    print("签发完成。部署时必须由管理员将根公钥、注册表、锚点放入受 ACL 保护的目录。")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    root = sub.add_parser("generate-root", help="离线生成根管理员密钥对")
    root.add_argument("--private-key", required=True)
    root.add_argument("--public-key", required=True)
    root.set_defaults(func=lambda a: cmd_generate_key(a, "根管理员"))

    verifier = sub.add_parser("generate-verifier", help="生成证据核验角色密钥对（须与根密钥分开保管）")
    verifier.add_argument("--private-key", required=True)
    verifier.add_argument("--public-key", required=True)
    verifier.set_defaults(func=lambda a: cmd_generate_key(a, "核验者"))

    sign = sub.add_parser("sign-registry", help="离线签署核验者注册表和部署锚点")
    sign.add_argument("--root-private-key", required=True)
    sign.add_argument("--root-public-key", required=True)
    sign.add_argument("--previous-registry")
    sign.add_argument("--previous-anchor")
    sign.add_argument("--verifiers-json", required=True)
    sign.add_argument("--registry-out", required=True)
    sign.add_argument("--anchor-out", required=True)
    sign.add_argument("--sequence", required=True, type=int)
    sign.add_argument("--valid-days", type=int, default=90)
    sign.add_argument("--trust-mode", choices=[
        "registered_issuer", "independent_verifier", "single_operator_dual_role"
    ], default="registered_issuer")
    sign.add_argument("--root-admin-role-id")
    sign.add_argument("--operator-principal-id")
    sign.add_argument("--operator-declaration-ref")
    sign.set_defaults(func=cmd_sign_registry)

    args = parser.parse_args()
    if getattr(args, "valid_days", 1) < 1 or getattr(args, "valid_days", 1) > 366:
        parser.error("--valid-days 必须在 1 到 366 之间")
    if getattr(args, "sequence", 1) < 1:
        parser.error("--sequence 必须大于 0")
    args.func(args)


if __name__ == "__main__":
    main()
