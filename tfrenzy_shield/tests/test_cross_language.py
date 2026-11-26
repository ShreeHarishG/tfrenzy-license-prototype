"""Cross-language tests: Node.js issuer-cli signs license.json -> Python tfrenzy_shield verifies."""

import json
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from tfrenzy_shield import load_keyring, verify_license_file, verify_license_json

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
                "--features",
                "core,vision",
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
            required_features=["core", "vision"],
            data_dir=self.data_dir,
        )
        self.assertTrue(res.valid, msg=res.message)
        self.assertEqual(res.code, "VALID")
        self.assertEqual(res.license["keyId"], "py-k1")
        self.assertEqual(res.license["features"], ["core", "vision"])

    def test_rejects_tampered_payload_and_missing_feature(self) -> None:
        keyring = load_keyring(self.keyring_path)
        raw = json.loads(self.license_path.read_text(encoding="utf-8"))

        # Missing feature
        feat_fail = verify_license_json(
            json.dumps(raw),
            keyring=keyring,
            expected_product_id="tfrenzy-cv-edge",
            expected_installation_id="inst_edge_001",
            required_features=["core", "ai-export"],
            enforce_clock_rollback=False,
        )
        self.assertFalse(feat_fail.valid)
        self.assertEqual(feat_fail.code, "FEATURE_NOT_ENABLED")

        # Tampered payload
        raw["payload"]["features"].append("ai-export")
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


if __name__ == "__main__":
    unittest.main()
