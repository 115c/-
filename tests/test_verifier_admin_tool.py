"""离线管理员工具的临时密钥冒烟测试；所有密钥只写入临时目录。"""
import base64
import contextlib
import io
import json
import tempfile
import time
import unittest
from argparse import Namespace
from pathlib import Path
from unittest import mock

from offline_admin import verifier_registry_admin as admin
from verifier_registry import load_registry, verifier_key_id


class TestOfflineVerifierAdminTool(unittest.TestCase):
    def test_generate_sign_registry_and_emergency_revoke(self):
        with tempfile.TemporaryDirectory() as temp:
            d = Path(temp)
            root_private = d / "root-private.pem"
            root_public = d / "trust_root.pub"
            verifier_private = d / "verifier-private.pem"
            verifier_public = d / "verifier-public.txt"
            password = "unit-test-long-passphrase"

            with mock.patch.object(admin.getpass, "getpass", side_effect=[password, password]), \
                 contextlib.redirect_stdout(io.StringIO()):
                admin.cmd_generate_key(Namespace(private_key=str(root_private), public_key=str(root_public)), "根管理员")
            with mock.patch.object(admin.getpass, "getpass", side_effect=[password, password]), \
                 contextlib.redirect_stdout(io.StringIO()):
                admin.cmd_generate_key(Namespace(private_key=str(verifier_private), public_key=str(verifier_public)), "核验者")

            verifier_pub_bytes = base64.b64decode(verifier_public.read_text().strip(), validate=True)
            key_id = verifier_key_id(verifier_pub_bytes)
            now = int(time.time())
            verifiers = {
                "verifiers": {
                    "unit-verifier": {
                        "status": "active",
                        "roles": ["evidence_verifier"],
                        "identity_verification": {
                            "method": "organization_directory",
                            "record_ref": "TEST-IDENTITY-RECORD",
                            "approved_by": "unit-admin",
                            "approved_at": now - 10,
                        },
                        "evidence_types": ["D"],
                        "keys": {
                            key_id: {
                                "public_key": base64.b64encode(verifier_pub_bytes).decode(),
                                "status": "active",
                                "not_before": now - 60,
                                "not_after": now + 86400,
                            }
                        },
                    }
                }
            }
            verifiers_path = d / "verifiers.json"
            verifiers_path.write_text(json.dumps(verifiers), encoding="utf-8")
            registry1 = d / "registry-v1.json"
            anchor1 = d / "anchor-v1.json"
            args = Namespace(
                root_private_key=str(root_private), root_public_key=str(root_public),
                previous_registry=None, previous_anchor=None,
                verifiers_json=str(verifiers_path), registry_out=str(registry1),
                anchor_out=str(anchor1), sequence=1, valid_days=30,
            )
            with mock.patch.object(admin.getpass, "getpass", return_value=password), \
                 contextlib.redirect_stdout(io.StringIO()):
                admin.cmd_sign_registry(args)
            loaded, error, metadata = load_registry(root_public, registry1, anchor1)
            self.assertIsNone(error)
            self.assertIn("unit-verifier", loaded)
            self.assertEqual(metadata["registry_sequence"], 1)

            # 发布 sequence=2 的空注册表，验证可执行紧急全体撤销且 fail closed。
            empty_path = d / "empty-verifiers.json"
            empty_path.write_text('{"verifiers": {}}', encoding="utf-8")
            registry2 = d / "registry-v2.json"
            anchor2 = d / "anchor-v2.json"
            args2 = Namespace(
                root_private_key=str(root_private), root_public_key=str(root_public),
                previous_registry=str(registry1), previous_anchor=str(anchor1),
                verifiers_json=str(empty_path), registry_out=str(registry2),
                anchor_out=str(anchor2), sequence=2, valid_days=30,
            )
            with mock.patch.object(admin.getpass, "getpass", return_value=password), \
                 contextlib.redirect_stdout(io.StringIO()):
                admin.cmd_sign_registry(args2)
            revoked, revoke_error, revoke_meta = load_registry(root_public, registry2, anchor2)
            self.assertEqual(revoked, {})
            self.assertEqual(revoke_error, "no_active_evidence_verifiers")
            self.assertEqual(revoke_meta["registry_sequence"], 2)

            # sequence 不能重复：即使上一版是紧急撤销注册表，也不能回退或重放旧编号。
            bad_args = Namespace(
                root_private_key=str(root_private), root_public_key=str(root_public),
                previous_registry=str(registry2), previous_anchor=str(anchor2),
                verifiers_json=str(verifiers_path), registry_out=str(d / "bad-registry.json"),
                anchor_out=str(d / "bad-anchor.json"), sequence=2, valid_days=30,
            )
            with mock.patch.object(admin.getpass, "getpass", return_value=password), \
                 contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(SystemExit, "严格大于"):
                    admin.cmd_sign_registry(bad_args)

    def test_single_operator_dual_role_registry_is_signed_and_explicitly_classified(self):
        with tempfile.TemporaryDirectory() as temp:
            d = Path(temp)
            root_private = d / "root-private.pem"
            root_public = d / "trust_root.pub"
            verifier_private = d / "verifier-private.pem"
            verifier_public = d / "verifier-public.txt"
            password = "unit-test-long-passphrase"

            with mock.patch.object(admin.getpass, "getpass", side_effect=[password, password]), \
                 contextlib.redirect_stdout(io.StringIO()):
                admin.cmd_generate_key(Namespace(private_key=str(root_private), public_key=str(root_public)), "根管理员")
            with mock.patch.object(admin.getpass, "getpass", side_effect=[password, password]), \
                 contextlib.redirect_stdout(io.StringIO()):
                admin.cmd_generate_key(Namespace(private_key=str(verifier_private), public_key=str(verifier_public)), "核验者")

            verifier_pub_bytes = base64.b64decode(verifier_public.read_text().strip(), validate=True)
            key_id = verifier_key_id(verifier_pub_bytes)
            now = int(time.time())
            source = {
                "verifiers": {
                    "evidence-verifier-role": {
                        "status": "active",
                        "roles": ["evidence_verifier"],
                        "evidence_types": ["D", "T"],
                        "keys": {
                            key_id: {
                                "public_key": base64.b64encode(verifier_pub_bytes).decode(),
                                "status": "active",
                                "not_before": now - 60,
                                "not_after": now + 86400,
                            }
                        },
                    }
                }
            }
            source_path = d / "single-operator-source.json"
            source_path.write_text(json.dumps(source), encoding="utf-8")
            registry_path = d / "registry-v2.json"
            anchor_path = d / "anchor-v2.json"
            args = Namespace(
                root_private_key=str(root_private), root_public_key=str(root_public),
                previous_registry=None, previous_anchor=None,
                verifiers_json=str(source_path), registry_out=str(registry_path),
                anchor_out=str(anchor_path), sequence=1, valid_days=30,
                trust_mode="single_operator_dual_role",
                root_admin_role_id="root-admin-role",
                operator_principal_id="operator-001",
                operator_declaration_ref="SELF-DECLARATION-TEST-001",
            )
            with mock.patch.object(admin.getpass, "getpass", return_value=password), \
                 contextlib.redirect_stdout(io.StringIO()):
                admin.cmd_sign_registry(args)

            loaded, error, metadata = load_registry(root_public, registry_path, anchor_path)
            self.assertIsNone(error)
            self.assertEqual(metadata["registry_version"], 2)
            self.assertEqual(metadata["trust_mode"], "single_operator_dual_role")
            self.assertEqual(metadata["operator_principal_id"], "operator-001")
            self.assertEqual(metadata["independence_status"], "not_independent_self_review")
            verifier = loaded["evidence-verifier-role"]
            self.assertEqual(verifier["verification_class"], "single_operator_self_review")
            self.assertFalse(verifier["independence_status"] == "independent")


    def test_independent_verifier_mode_signs_v3_registry(self):
        with tempfile.TemporaryDirectory() as temp:
            d = Path(temp)
            root_private = d / "root-private.pem"
            root_public = d / "trust_root.pub"
            verifier_private = d / "verifier-private.pem"
            verifier_public = d / "verifier-public.txt"
            password = "unit-test-long-passphrase"

            with mock.patch.object(admin.getpass, "getpass", side_effect=[password, password]), \\
                 contextlib.redirect_stdout(io.StringIO()):
                admin.cmd_generate_key(
                    Namespace(private_key=str(root_private), public_key=str(root_public)),
                    "根管理员",
                )
            with mock.patch.object(admin.getpass, "getpass", side_effect=[password, password]), \\
                 contextlib.redirect_stdout(io.StringIO()):
                admin.cmd_generate_key(
                    Namespace(private_key=str(verifier_private), public_key=str(verifier_public)),
                    "核验者",
                )

            public = base64.b64decode(verifier_public.read_text().strip(), validate=True)
            key_id = verifier_key_id(public)
            now = int(time.time())
            source = {
                "verifiers": {
                    "independent-reviewer-role": {
                        "status": "active",
                        "roles": ["evidence_verifier"],
                        "identity_verification": {
                            "method": "organization_directory",
                            "record_ref": "ADMIN-TOOL-INDEPENDENT-REVIEW-001",
                            "approved_by": "offline-root-admin",
                            "approved_by_principal_id": "admin-person-01",
                            "principal_id": "reviewer-person-02",
                            "approved_at": now - 10,
                            "independence_status": "independent",
                        },
                        "evidence_types": ["D"],
                        "keys": {
                            key_id: {
                                "public_key": base64.b64encode(public).decode("ascii"),
                                "status": "active",
                                "not_before": now - 60,
                                "not_after": now + 86400,
                            }
                        },
                    }
                }
            }
            source_path = d / "independent-verifiers.json"
            source_path.write_text(json.dumps(source), encoding="utf-8")
            registry_path = d / "registry-v3.json"
            anchor_path = d / "anchor-v3.json"
            args = Namespace(
                root_private_key=str(root_private), root_public_key=str(root_public),
                previous_registry=None, previous_anchor=None,
                verifiers_json=str(source_path), registry_out=str(registry_path),
                anchor_out=str(anchor_path), sequence=1, valid_days=30,
                trust_mode="independent_verifier",
            )
            with mock.patch.object(admin.getpass, "getpass", return_value=password), \\
                 contextlib.redirect_stdout(io.StringIO()):
                admin.cmd_sign_registry(args)

            loaded, error, metadata = load_registry(root_public, registry_path, anchor_path)
            self.assertIsNone(error)
            self.assertEqual(metadata["registry_version"], 3)
            self.assertEqual(metadata["trust_mode"], "independent_verifier")
            self.assertEqual(
                loaded["independent-reviewer-role"]["verification_class"],
                "independent_verifier",
            )

if __name__ == "__main__":
    unittest.main(verbosity=2)
