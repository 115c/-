"""外部授权密钥管理工具。

示例：
  python authorization_tools.py keygen --principal operator-01 --roles authorizer
  python authorization_tools.py keygen --principal reviewer-01 --roles verifier
  python authorization_tools.py issue --private-key ~/.five_pillars/operator-01.pem \
      --principal operator-01 --role authorizer --action approve --subject P1

私钥由外部人员保管；不要把私钥提交到仓库或交给模型。
"""
import argparse
import base64
import getpass
import json
import os
import secrets
import time
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from authorization import TRUST_STORE_PATH, canonical_json


def _write_private_key(path, private_key):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    password = getpass.getpass("为私钥设置独立口令（至少 12 位）: ")
    confirm = getpass.getpass("再次输入私钥口令: ")
    if len(password) < 12 or password != confirm:
        raise SystemExit("口令不足 12 位或两次输入不一致")
    pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(password.encode("utf-8")),
    )
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
        f.flush()
        os.fsync(f.fileno())
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def keygen(principal, roles, private_key_path, trust_store_path):
    if not principal or not set(roles).issubset({"authorizer", "verifier"}):
        raise SystemExit("主体名无效或角色无效")
    trust_path = Path(trust_store_path)
    trust_path.parent.mkdir(parents=True, exist_ok=True)
    if trust_path.exists():
        trust = json.loads(trust_path.read_text(encoding="utf-8"))
    else:
        trust = {"principals": {}}
    if principal in trust["principals"]:
        raise SystemExit("主体已存在；轮换密钥请先走独立密钥轮换流程")
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    # 先安全写出加密私钥；若口令设置失败，不留下无对应私钥的信任条目。
    _write_private_key(private_key_path, private)
    trust["principals"][principal] = {
        "public_key": base64.b64encode(public).decode("ascii"),
        "roles": sorted(set(roles)),
    }
    tmp = trust_path.with_suffix(trust_path.suffix + ".tmp")
    tmp.write_text(json.dumps(trust, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, trust_path)
    try:
        os.chmod(trust_path, 0o600)
    except OSError:
        pass
    print(f"已登记公钥主体：{principal}；角色：{','.join(sorted(set(roles)))}")
    print(f"私钥位置：{private_key_path}")
    print(f"信任库：{trust_path}")
    print("请把私钥放在独立授权者账户/设备；不要复制到模型工作目录。")


def issue(private_key_path, principal, role, action, subject, ttl):
    allowed_actions = {
        "authorizer": {"approve", "reject", "rollback"},
        "verifier": {"verify"},
    }
    if role not in allowed_actions or action not in allowed_actions[role] or ttl < 1 or ttl > 600:
        raise SystemExit("角色/动作组合无效，或 TTL 不在 1-600 秒之间")
    password = getpass.getpass("输入私钥口令: ")
    try:
        private = serialization.load_pem_private_key(
            Path(private_key_path).read_bytes(), password=password.encode("utf-8"))
    except Exception as exc:
        raise SystemExit("私钥无法解锁") from exc
    now = int(time.time())
    payload = {
        "principal": principal, "role": role, "action": action,
        "subject": str(subject), "issued_at": now, "expires_at": now + ttl,
        "nonce": secrets.token_hex(16),
    }
    token = {
        "payload": payload,
        "signature": base64.b64encode(private.sign(canonical_json(payload))).decode("ascii"),
    }
    print(json.dumps(token, ensure_ascii=False, indent=2))


def main():
    parser = argparse.ArgumentParser(description="五柱外部授权 Ed25519 工具")
    sub = parser.add_subparsers(dest="command", required=True)
    p_key = sub.add_parser("keygen")
    p_key.add_argument("--principal", required=True)
    p_key.add_argument("--roles", required=True, help="authorizer,verifier")
    p_key.add_argument("--private-key", required=True)
    p_key.add_argument("--trust-store", default=str(TRUST_STORE_PATH))
    p_issue = sub.add_parser("issue")
    p_issue.add_argument("--private-key", required=True)
    p_issue.add_argument("--principal", required=True)
    p_issue.add_argument("--role", required=True, choices=["authorizer", "verifier"])
    p_issue.add_argument("--action", required=True, choices=["verify", "approve", "reject", "rollback"])
    p_issue.add_argument("--subject", required=True)
    p_issue.add_argument("--ttl", type=int, default=120)
    args = parser.parse_args()
    if args.command == "keygen":
        keygen(args.principal, [x.strip() for x in args.roles.split(",") if x.strip()],
               args.private_key, args.trust_store)
    else:
        issue(args.private_key, args.principal, args.role, args.action, args.subject, args.ttl)


if __name__ == "__main__":
    main()
