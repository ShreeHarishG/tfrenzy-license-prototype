"""Cross-language tests: Node.js issuer-cli signs license.json -> Python tfrenzy_shield verifies."""

import json
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from tfrenzy_shield import (
    activate_with_token,
    create_request_code,
    load_keyring,
    reset_password_with_token,
    set_admin_password,
    update_keyring_with_token,
    verify_admin_password,
    verify_license_file,
    verify_license_json,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
ISSUER_CLI = REPO_ROOT / "issuer-cli" / "dist" / "src" / "cli.js"


class TestCrossLanguageNodeToPython(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmp.name)
        self.keys_dir = self.tmp_path / "keys"
        self.data_dir = self.tmp_path / "py-client-data"
        self.keyring_path = self.keys_dir / "keyring.json"
        self.license_path = self.tmp_path / "license.json"

        # Generate keyId "py-k1" using Node.js issuer-cli
        subprocess.run(
            [
                "node",
                str(ISSUER_CLI),
                "keys",
                "generate",
                "--key-id",
                "py-k1",
                "--out-dir",
                str(self.keys_dir),
            ],
            check=True,
            capture_output=True,
            text=True,
        )

        # Issue license.json using Node.js issuer-cli
        subprocess.run(
            [
                "node",
                str(ISSUER_CLI),
                "license",
                "issue",
                "--private-key",
                str(self.keys_dir / "py-k1.private.pem"),
                "--key-id",
                "py-k1",
                "--product",
                "tfrenzy-cv-edge",
                "--installation",
                "inst_edge_001",
                "--days",
                "60",
                "--out",
                str(self.license_path),
            ],
            check=True,
            capture_output=True,
            text=True,
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_node_signed_license_verifies_in_python(self) -> None:
        res = verify_license_file(
            self.license_path,
            keyring_path=self.keyring_path,
            expected_product_id="tfrenzy-cv-edge",
            expected_installation_id="inst_edge_001",
            data_dir=self.data_dir,
        )
        self.assertTrue(res.valid, msg=res.message)
        self.assertEqual(res.code, "VALID")
        self.assertEqual(res.license["keyId"], "py-k1")

    def test_rejects_tampered_payload(self) -> None:
        keyring = load_keyring(self.keyring_path)
        raw = json.loads(self.license_path.read_text(encoding="utf-8"))

        # Tampered payload
        raw["payload"]["expiresAt"] = "2099-01-01T00:00:00.000Z"
        tamper_fail = verify_license_json(
            json.dumps(raw),
            keyring=keyring,
            expected_product_id="tfrenzy-cv-edge",
            expected_installation_id="inst_edge_001",
            enforce_clock_rollback=False,
        )
        self.assertFalse(tamper_fail.valid)
        self.assertEqual(tamper_fail.code, "INVALID_SIGNATURE")

    def test_rejects_revoked_key_and_clock_rollback(self) -> None:
        now = datetime.now(timezone.utc)
        ok_res = verify_license_file(
            self.license_path,
            keyring_path=self.keyring_path,
            expected_product_id="tfrenzy-cv-edge",
            expected_installation_id="inst_edge_001",
            now=now,
            data_dir=self.data_dir,
        )
        self.assertTrue(ok_res.valid)

        # Roll clock back 2 hours
        rollback_res = verify_license_file(
            self.license_path,
            keyring_path=self.keyring_path,
            expected_product_id="tfrenzy-cv-edge",
            expected_installation_id="inst_edge_001",
            now=now - timedelta(hours=2),
            data_dir=self.data_dir,
        )
        self.assertFalse(rollback_res.valid)
        self.assertEqual(rollback_res.code, "CLOCK_ROLLBACK_DETECTED")

        # Revoke keyId via Node.js issuer-cli and verify Python rejects it
        subprocess.run(
            [
                "node",
                str(ISSUER_CLI),
                "keys",
                "revoke",
                "--key-id",
                "py-k1",
                "--keyring",
                str(self.keyring_path),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        revoked_res = verify_license_file(
            self.license_path,
            keyring_path=self.keyring_path,
            expected_product_id="tfrenzy-cv-edge",
            expected_installation_id="inst_edge_001",
            now=now + timedelta(minutes=1),
            data_dir=self.data_dir,
        )
        self.assertFalse(revoked_res.valid)
        self.assertEqual(revoked_res.code, "REVOKED_KEY_ID")

    def test_hikvision_style_token_activation_password_reset_and_key_rotation(self) -> None:
        # 1. Python creates TFREQ1 activation request -> Node CLI issues encrypted TFLIC2 -> Python activates
        req_act = create_request_code(
            action="activate",
            product_id="tfrenzy-cv-edge",
            data_dir=self.data_dir,
        )
        self.assertTrue(req_act.startswith("TFREQ1."))

        lic_tok = subprocess.run(
            [
                "node",
                str(ISSUER_CLI),
                "token",
                "issue",
                "--request",
                req_act,
                "--private-key",
                str(self.keys_dir / "py-k1.private.pem"),
                "--key-id",
                "py-k1",
                "--days",
                "30",
            ],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        self.assertTrue(lic_tok.startswith("TFLIC2."))

        act_res = activate_with_token(
            lic_tok,
            keyring_path=self.keyring_path,
            expected_product_id="tfrenzy-cv-edge",
            data_dir=self.data_dir,
        )
        self.assertTrue(act_res.valid, msg=act_res.message)

        # Verify persisted token works on subsequent startup without license.json
        startup_res = verify_license_file(
            keyring_path=self.keyring_path,
            expected_product_id="tfrenzy-cv-edge",
            data_dir=self.data_dir,
        )
        self.assertTrue(startup_res.valid, msg=startup_res.message)

        # 2. Password reset token (single-use TFRST2)
        set_admin_password("initPass1", product_id="tfrenzy-cv-edge", data_dir=self.data_dir)
        req_rst = create_request_code(
            action="reset-password",
            product_id="tfrenzy-cv-edge",
            data_dir=self.data_dir,
        )
        rst_tok = subprocess.run(
            [
                "node",
                str(ISSUER_CLI),
                "token",
                "reset-password",
                "--request",
                req_rst,
                "--private-key",
                str(self.keys_dir / "py-k1.private.pem"),
                "--key-id",
                "py-k1",
            ],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        self.assertTrue(rst_tok.startswith("TFRST2."))

        ok_rst, code_rst, _ = reset_password_with_token(
            rst_tok,
            "brandNew2",
            keyring_path=self.keyring_path,
            expected_product_id="tfrenzy-cv-edge",
            data_dir=self.data_dir,
        )
        self.assertTrue(ok_rst, msg=code_rst)
        self.assertTrue(verify_admin_password("brandNew2", product_id="tfrenzy-cv-edge", data_dir=self.data_dir))

        # Replay fails
        ok_replay, code_replay, _ = reset_password_with_token(
            rst_tok,
            "hacked33",
            keyring_path=self.keyring_path,
            expected_product_id="tfrenzy-cv-edge",
            data_dir=self.data_dir,
        )
        self.assertFalse(ok_replay)
        self.assertEqual(code_replay, "NONCE_UNKNOWN_OR_REUSED")

        # 3. Key rotation update token (TFKEY2)
        subprocess.run(
            [
                "node",
                str(ISSUER_CLI),
                "keys",
                "generate",
                "--key-id",
                "py-k2",
                "--out-dir",
                str(self.keys_dir),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        req_key = create_request_code(
            action="rotate-key",
            product_id="tfrenzy-cv-edge",
            data_dir=self.data_dir,
        )
        key_tok = subprocess.run(
            [
                "node",
                str(ISSUER_CLI),
                "token",
                "rotate-key",
                "--request",
                req_key,
                "--private-key",
                str(self.keys_dir / "py-k1.private.pem"),
                "--key-id",
                "py-k1",
                "--keyring",
                str(self.keyring_path),
            ],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        self.assertTrue(key_tok.startswith("TFKEY2."))

        ok_key, code_key, _ = update_keyring_with_token(
            key_tok,
            keyring_path=self.keyring_path,
            expected_product_id="tfrenzy-cv-edge",
            data_dir=self.data_dir,
        )
        self.assertTrue(ok_key, msg=code_key)
        self.assertIn("py-k2", load_keyring(self.keyring_path))

        # 4. Also verify writable local keyring in data_dir works without passing keyring_path
        local_kr = self.data_dir / "keyring.json"
        local_kr.write_text(self.keyring_path.read_text(encoding="utf-8"), encoding="utf-8")
        no_kr_res = verify_license_file(
            expected_product_id="tfrenzy-cv-edge",
            data_dir=self.data_dir,
        )
        self.assertTrue(no_kr_res.valid, msg=no_kr_res.message)


if __name__ == "__main__":
    unittest.main()
