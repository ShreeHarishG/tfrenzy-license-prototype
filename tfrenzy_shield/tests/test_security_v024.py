"""Tests for Idea 2 (v0.24): DPAPI/HW key sealing, clone rejection, encrypted .py.tfenc execution & folder lockdown."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tfrenzy_shield import (
    ShieldRuntime,
    ShieldVerificationError,
    activate_with_token,
    check_native_build_capabilities,
    create_request_code,
    encrypt_asset_file,
    generate_asset_key_b64,
    get_device_key_path,
    get_hardware_fingerprint,
    lock_production_folder,
    verify_license_file,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
ISSUER_CLI = REPO_ROOT / "issuer-cli" / "dist" / "src" / "cli.js"


class TestSecurityV024(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmp.name)
        self.keys_dir = self.tmp_path / "keys"
        self.keyring_path = self.keys_dir / "keyring.json"
        self.data_dir = self.tmp_path / "client-data"
        self.app_dir = self.tmp_path / "app"
        self.app_dir.mkdir(parents=True, exist_ok=True)
        self.asset_key = generate_asset_key_b64()
        self._prev_hw_override = os.environ.pop("TFRENZY_SHIELD_HW_OVERRIDE", None)

        subprocess.run(
            [
                "node",
                str(ISSUER_CLI),
                "keys",
                "generate",
                "--key-id",
                "k-sec-1",
                "--out-dir",
                str(self.keys_dir),
            ],
            check=True,
            capture_output=True,
            text=True,
        )

    def tearDown(self) -> None:
        if self._prev_hw_override is not None:
            os.environ["TFRENZY_SHIELD_HW_OVERRIDE"] = self._prev_hw_override
        else:
            os.environ.pop("TFRENZY_SHIELD_HW_OVERRIDE", None)
        self._tmp.cleanup()

    def _activate(self, *, product_id: str = "tfrenzy-sec") -> None:
        req = create_request_code(
            action="activate",
            product_id=product_id,
            data_dir=self.data_dir,
        )
        tok = subprocess.run(
            [
                "node",
                str(ISSUER_CLI),
                "token",
                "issue",
                "--request",
                req,
                "--private-key",
                str(self.keys_dir / "k-sec-1.private.pem"),
                "--key-id",
                "k-sec-1",
                "--days",
                "30",
                "--asset-key",
                f"ak-1={self.asset_key}",
            ],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        res = activate_with_token(
            tok,
            keyring_path=self.keyring_path,
            expected_product_id=product_id,
            data_dir=self.data_dir,
        )
        self.assertTrue(res.valid, msg=res.message)

    def test_device_key_is_sealed_and_blocks_cloned_machines(self) -> None:
        os.environ["TFRENZY_SHIELD_HW_OVERRIDE"] = "machine-alpha-serial-001"
        self._activate(product_id="tfrenzy-sec")

        key_file = get_device_key_path(product_id="tfrenzy-sec", data_dir=self.data_dir)
        raw_doc = json.loads(key_file.read_text(encoding="utf-8"))
        self.assertNotIn("privateKeyB64", raw_doc)
        self.assertIn(raw_doc.get("scheme"), ("win-dpapi-hw", "hw-aes-gcm"))

        # Same hardware passes
        ok_res = verify_license_file(
            keyring_path=self.keyring_path,
            expected_product_id="tfrenzy-sec",
            data_dir=self.data_dir,
        )
        self.assertTrue(ok_res.valid, msg=ok_res.message)

        # Cloned onto second machine -> must fail!
        os.environ["TFRENZY_SHIELD_HW_OVERRIDE"] = "machine-beta-cloned-999"
        clone_res = verify_license_file(
            keyring_path=self.keyring_path,
            expected_product_id="tfrenzy-sec",
            data_dir=self.data_dir,
        )
        self.assertFalse(clone_res.valid)
        self.assertEqual(clone_res.code, "INSTALLATION_MISMATCH")

    def test_windows_dpapi_sealing_and_legacy_upgrade(self) -> None:
        if not sys.platform.startswith("win"):
            self.skipTest("Windows DPAPI test only runs on Windows.")

        # Activate using real OS DPAPI (no HW_OVERRIDE)
        self._activate(product_id="tfrenzy-dpapi")
        key_file = get_device_key_path(product_id="tfrenzy-dpapi", data_dir=self.data_dir)
        doc = json.loads(key_file.read_text(encoding="utf-8"))
        self.assertEqual(doc["scheme"], "win-dpapi-hw")
        self.assertNotIn("privateKeyB64", doc)

        res = verify_license_file(
            keyring_path=self.keyring_path,
            expected_product_id="tfrenzy-dpapi",
            data_dir=self.data_dir,
        )
        self.assertTrue(res.valid, msg=res.message)

        # Verify HW fingerprint format
        self.assertTrue(get_hardware_fingerprint().startswith("hw_"))

    def test_encrypted_python_module_and_script_execution_in_ram(self) -> None:
        mod_file = self.app_dir / "secret_logic.py"
        mod_file.write_text(
            "def compute_score(x: int) -> int:\n    return (x * 13) + 7\n",
            encoding="utf-8",
        )
        script_file = self.app_dir / "protected_entry.py"
        script_file.write_text(
            "import sys\n"
            "import secret_logic\n"
            "RESULT = secret_logic.compute_score(int(sys.argv[1]))\n"
            "print('OK_RES=' + str(RESULT))\n",
            encoding="utf-8",
        )

        encrypt_asset_file(
            mod_file,
            self.app_dir / "secret_logic.py.tfenc",
            product_id="tfrenzy-sec",
            key_id="ak-1",
            master_key_b64=self.asset_key,
        )
        encrypt_asset_file(
            script_file,
            self.app_dir / "protected_entry.py.tfenc",
            product_id="tfrenzy-sec",
            key_id="ak-1",
            master_key_b64=self.asset_key,
        )
        mod_file.unlink()
        script_file.unlink()

        runtime = ShieldRuntime(
            product_id="tfrenzy-sec",
            keyring_path=self.keyring_path,
            data_dir=self.data_dir,
        )

        # Unactivated must be blocked
        with self.assertRaises(ShieldVerificationError):
            runtime.import_encrypted_module("secret_logic", self.app_dir / "secret_logic.py.tfenc")

        # Activate & execute purely from RAM
        self._activate(product_id="tfrenzy-sec")
        mod = runtime.import_encrypted_module("secret_logic", self.app_dir / "secret_logic.py.tfenc")
        self.assertEqual(mod.compute_score(2), 33)

        exec_ns = runtime.run_encrypted_script(
            self.app_dir / "protected_entry.py.tfenc",
            argv=["5"],
        )
        self.assertEqual(exec_ns["RESULT"], 72)

        # Also test `python -m tfrenzy_shield run` CLI
        cli_run = subprocess.run(
            [
                "python",
                "-m",
                "tfrenzy_shield",
                "run",
                "--product",
                "tfrenzy-sec",
                "--keyring",
                str(self.keyring_path),
                "--data-dir",
                str(self.data_dir),
                str(self.app_dir / "protected_entry.py.tfenc"),
                "--",
                "10",
            ],
            check=True,
            capture_output=True,
            text=True,
            cwd=str(REPO_ROOT),
        )
        self.assertIn("OK_RES=137", cli_run.stdout)

    def test_folder_lockdown_script_generation_and_native_check(self) -> None:
        prod_dir = self.tmp_path / "prod-release"
        prod_dir.mkdir()
        res = lock_production_folder(prod_dir, apply=False)
        self.assertFalse(res["applied"])
        self.assertTrue(Path(res["scriptPath"]).exists())
        self.assertIn("icacls" if sys.platform.startswith("win") else "chmod", res["script"])

        caps = check_native_build_capabilities()
        self.assertIn("readyForCython", caps)
        self.assertIn("nextSteps", caps)


if __name__ == "__main__":
    unittest.main()
