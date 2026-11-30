"""只用于测试的临时信任根/核验者密钥与签名注册表构造器。"""
import base64
import hashlib
import json
import time
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from verifier_registry import REGISTRY_ID, canonical_json, verifier_key_id


def raw_public(private_key):
    return private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def write_signed_registry(directory, verifier_private_key, issuer="test-verifier",
                          root_private_key=None, now=None, issuer_status="active",
                          roles=None, evidence_types=None, key_status="active",
                          identity_record=None, registry_sequence=1,
                          registry_expires_delta=86400, key_not_before_delta=-60,
                          key_not_after_delta=86400):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    current = int(time.time() if now is None else now)
    root_private_key = root_private_key or Ed25519PrivateKey.generate()
    verifier_public = raw_public(verifier_private_key)
    key_id = verifier_key_id(verifier_public)
    identity_record = identity_record or {
        "method": "organization_directory",
        "record_ref": "TEST-IDENTITY-REVIEW-001",
        "approved_by": "test-root-admin",
        "approved_at": current - 10,
    }
    record = {
        "status": issuer_status,
        "roles": roles if roles is not None else ["evidence_verifier"],
        "identity_verification": identity_record,
        "evidence_types": evidence_types if evidence_types is not None else ["*"],
        "keys": {
            key_id: {
                "public_key": base64.b64encode(verifier_public).decode("ascii"),
                "status": key_status,
                "not_before": current + key_not_before_delta,
                "not_after": current + key_not_after_delta,
            }
        },
    }
    registry_payload = {
        "registry_version": 1,
        "registry_id": REGISTRY_ID,
        "sequence": registry_sequence,
        "issued_at": current - 5,
        "expires_at": current + registry_expires_delta,
        "verifiers": {issuer: record},
    }
    registry = {
        **registry_payload,
        "signature": base64.b64encode(
            root_private_key.sign(canonical_json(registry_payload))).decode("ascii"),
    }
    registry_hash = hashlib.sha256(canonical_json(registry)).hexdigest()
    anchor_payload = {
        "registry_id": REGISTRY_ID,
        "sequence": registry_sequence,
        "registry_sha256": registry_hash,
        "issued_at": current - 4,
    }
    anchor = {
        **anchor_payload,
        "signature": base64.b64encode(
            root_private_key.sign(canonical_json(anchor_payload))).decode("ascii"),
    }
    root_path = directory / "trust_root.pub"
    registry_path = directory / "trusted_evidence_registry.json"
    anchor_path = directory / "trusted_evidence_registry.anchor.json"
    root_path.write_text(base64.b64encode(raw_public(root_private_key)).decode("ascii"), encoding="ascii")
    registry_path.write_text(json.dumps(registry, ensure_ascii=False, indent=2), encoding="utf-8")
    anchor_path.write_text(json.dumps(anchor, ensure_ascii=False, indent=2), encoding="utf-8")
    return {
        "root_private_key": root_private_key,
        "verifier_private_key": verifier_private_key,
        "issuer": issuer,
        "key_id": key_id,
        "root_path": root_path,
        "registry_path": registry_path,
        "anchor_path": anchor_path,
        "registry": registry,
        "anchor": anchor,
    }


def signed_receipt(evidence, proposition, private_key, issuer, key_id, now=None,
                   expires_delta=300):
    from pillars.cognition import claim_digest, evidence_digest
    current = int(time.time() if now is None else now)
    payload = {
        "version": 1,
        "issuer": issuer,
        "key_id": key_id,
        "decision": "supports",
        "claim_sha256": claim_digest(proposition),
        "evidence_sha256": evidence_digest(evidence),
        "issued_at": current,
        "expires_at": current + expires_delta,
    }
    return {
        **payload,
        "signature": base64.b64encode(private_key.sign(
            __import__("pillars.cognition", fromlist=["canonical_json"]).canonical_json(payload)
        )).decode("ascii"),
    }
