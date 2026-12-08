"""End-to-end cross-language tests for TFENC1 asset encryption & PyTorch in-memory loading."""

import json
import os
import pickle
import subprocess
import tempfile
import unittest
from pathlib import Path

import torch
import torch.nn as nn
from safetensors.torch import save_file as save_safetensors

from tfrenzy_shield import (
    ShieldRuntime,
    ShieldVerificationError,
    activate_with_token,
    create_request_code,
    encrypt_asset_file,
    open_wiped_stream,
    read_encrypted_header,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
ISSUER_CLI = REPO_ROOT / "issuer-cli" / "dist" / "src" / "cli.js"
CORE_ASSET_TEST_HELPER = (
    "import { decryptAssetFileToBuffer } from './tfrenzy-shield-core/dist/src/index.js';"
    "const [encPath, prod, keyId, keyVal] = process.argv.slice(1);"
    "const r = await decryptAssetFileToBuffer(encPath, { expectedProductId: prod, assetKeys: { [keyId]: keyVal } });"
    "console.log(JSON.stringify({ ok: true, name: r.header.originalName, len: r.plaintext.byteLength, text: r.plaintext.toString('utf8') }));"
)


class TinyOcrNet(nn.Module):
    def __init__(self) -> None:
        super().__init__()
        self.fc = nn.Linear(4, 2)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.fc(x)


class TestAssetsAndPytorch(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmp.name)
        self.keys_dir = self.tmp_path / "keys"
        self.keyring_path = self.keys_dir / "keyring.json"
        self.asset_store = self.tmp_path / "vendor-data" / "asset-keys.json"
        self.client_data = self.tmp_path / "client-data"
        self.assets_dir = self.tmp_path / "app-assets"
        self.assets_dir.mkdir(parents=True, exist_ok=True)

        # 1. Generate vendor Ed25519 key + per-product asset key
        subprocess.run(
            [
                "node",
                str(ISSUER_CLI),
                "keys",
                "generate",
                "--key-id",
                "k-py-1",
                "--out-dir",
                str(self.keys_dir),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        init_res = subprocess.run(
            [
                "node",
                str(ISSUER_CLI),
                "assets",
                "init-key",
                "--product",
                "tfrenzy-ocr",
                "--keys-file",
                str(self.asset_store),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        self.asset_key_info = json.loads(init_res.stdout)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _activate_client(self, *, days: int = 30) -> None:
        req = create_request_code(
            action="activate",
            product_id="tfrenzy-ocr",
            data_dir=self.client_data,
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
                str(self.keys_dir / "k-py-1.private.pem"),
                "--key-id",
                "k-py-1",
                "--days",
                str(days),
                "--asset-keys-file",
                str(self.asset_store),
            ],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        res = activate_with_token(
            tok,
            keyring_path=self.keyring_path,
            expected_product_id="tfrenzy-ocr",
            data_dir=self.client_data,
        )
        self.assertTrue(res.valid, msg=res.message)

    def test_node_encrypts_pytorch_models_images_and_python_loads_zero_disk(self) -> None:
        torch.manual_seed(42)
        model = TinyOcrNet()
        sample_in = torch.tensor([[1.0, 2.0, 3.0, 4.0]])
        with torch.no_grad():
            expected_out = model(sample_in)

        # Save .pt, .safetensors, .pkl, and binary image/raw files
        pt_file = self.assets_dir / "line_crnn_best.pt"
        st_file = self.assets_dir / "line_crnn_st.safetensors"
        pkl_file = self.assets_dir / "char_lm.pkl"
        img_file = self.assets_dir / "banner.png"
        torch.save(model.state_dict(), pt_file)
        save_safetensors(model.state_dict(), str(st_file))
        with pkl_file.open("wb") as fh:
            pickle.dump({"vocab": ["a", "b", "c"], "score": 0.99}, fh)
        img_bytes = b"\x89PNG\r\n\x1a\n" + os.urandom(5000)
        img_file.write_bytes(img_bytes)

        # Encrypt entire folder via Node issuer-cli
        subprocess.run(
            [
                "node",
                str(ISSUER_CLI),
                "assets",
                "encrypt",
                "--in",
                str(self.assets_dir),
                "--product",
                "tfrenzy-ocr",
                "--keys-file",
                str(self.asset_store),
            ],
            check=True,
            capture_output=True,
            text=True,
        )

        # Remove all plaintext files so only .tfenc files exist on disk!
        for p in (pt_file, st_file, pkl_file, img_file):
            p.unlink()

        runtime = ShieldRuntime(
            product_id="tfrenzy-ocr",
            keyring_path=self.keyring_path,
            data_dir=self.client_data,
        )

        # Unactivated device must be blocked!
        with self.assertRaises(ShieldVerificationError) as unact_ctx:
            runtime.load_torch_model(pt_file, model_factory=TinyOcrNet)
        self.assertEqual(unact_ctx.exception.code, "LICENSE_FILE_NOT_FOUND")

        # Activate device offline via TFLIC2 containing assetKeys
        self._activate_client(days=30)

        # 1. Load encrypted .pt model in memory & run inference
        loaded_pt = runtime.load_torch_model(pt_file, model_factory=TinyOcrNet)
        with torch.no_grad():
            self.assertTrue(torch.allclose(loaded_pt(sample_in), expected_out))

        # 2. Load encrypted .safetensors model in memory & run inference
        loaded_st = runtime.load_torch_model(st_file, model_factory=TinyOcrNet)
        with torch.no_grad():
            self.assertTrue(torch.allclose(loaded_st(sample_in), expected_out))

        # 3. Transparent fallback from .pt -> .safetensors.tfenc when converted
        pt_named = self.assets_dir / "converted_model.pt"
        st_renamed = self.assets_dir / "converted_model.safetensors.tfenc"
        (self.assets_dir / "line_crnn_st.safetensors.tfenc").replace(st_renamed)
        loaded_auto = runtime.load_torch_model(pt_named, model_factory=TinyOcrNet)
        with torch.no_grad():
            self.assertTrue(torch.allclose(loaded_auto(sample_in), expected_out))

        # 4. Load encrypted .pkl in memory
        lm_obj = runtime.load_pickle(pkl_file)
        self.assertEqual(lm_obj["vocab"], ["a", "b", "c"])

        # 5. Decrypt image bytes in memory & confirm stream zeroing wipes buffer
        self.assertEqual(runtime.decrypt_bytes(img_file), img_bytes)
        _, raw_buf = runtime.decrypt_into_buffer(img_file)
        with open_wiped_stream(raw_buf) as s:
            self.assertEqual(s.read(), img_bytes)
        self.assertTrue(all(b == 0 for b in raw_buf))

        # 6. Tampering any byte of encrypted .pt.tfenc must fail authentication
        enc_pt = Path(str(pt_file) + ".tfenc")
        tampered = bytearray(enc_pt.read_bytes())
        tampered[-10] ^= 0xFF
        enc_pt.write_bytes(tampered)
        with self.assertRaises(ShieldVerificationError) as tamper_ctx:
            runtime.load_state_dict(pt_file)
        self.assertEqual(tamper_ctx.exception.code, "DECRYPTION_FAILED")

    def test_python_cli_convert_safetensors_and_node_cross_decrypt(self) -> None:
        model = TinyOcrNet()
        raw_pt = self.assets_dir / "convert_me.pt"
        torch.save({"state_dict": model.state_dict()}, raw_pt)

        # Convert .pt -> .safetensors.tfenc and delete original via Python CLI
        enc_cmd = subprocess.run(
            [
                "python",
                "-m",
                "tfrenzy_shield",
                "encrypt-asset",
                "--in",
                str(raw_pt),
                "--product",
                "tfrenzy-ocr",
                "--key-id",
                self.asset_key_info["keyId"],
                "--asset-key",
                self.asset_key_info["keyB64Url"],
                "--convert-safetensors",
                "--delete-source",
            ],
            check=True,
            capture_output=True,
            text=True,
            cwd=str(REPO_ROOT),
        )
        res_json = json.loads(enc_cmd.stdout)
        self.assertTrue(res_json["ok"])
        out_enc = Path(res_json["files"][0]["output"])
        self.assertTrue(out_enc.name.endswith(".safetensors.tfenc"))
        self.assertFalse(raw_pt.exists())

        hdr = read_encrypted_header(out_enc)
        self.assertEqual(hdr["assetType"], "safetensors")

        # Also test Python-encrypted raw file decrypts cleanly inside Node.js!
        raw_cfg = self.assets_dir / "app_secret.txt"
        raw_cfg.write_text("hello-from-python-tfenc1", encoding="utf-8")
        py_enc = self.assets_dir / "app_secret.txt.tfenc"
        encrypt_asset_file(
            raw_cfg,
            py_enc,
            product_id="tfrenzy-ocr",
            key_id="ak-py",
            master_key_b64=self.asset_key_info["keyB64Url"],
            chunk_size=4096,
        )

        node_dec = subprocess.run(
            [
                "node",
                "--input-type=module",
                "-e",
                CORE_ASSET_TEST_HELPER,
                str(py_enc),
                "tfrenzy-ocr",
                "ak-py",
                self.asset_key_info["keyB64Url"],
            ],
            check=True,
            capture_output=True,
            text=True,
            cwd=str(REPO_ROOT),
        )
        parsed_node = json.loads(node_dec.stdout)
        self.assertEqual(parsed_node["text"], "hello-from-python-tfenc1")

    def test_load_ultralytics_yolo_model_zero_disk(self) -> None:
        from ultralytics import YOLO

        # Create a tiny valid YOLO11 checkpoint, encrypt it, delete plaintext .pt
        yolo_raw = self.assets_dir / "tiny_yolo.pt"
        y_init = YOLO("yolo11n.yaml")
        torch.save({"model": y_init.model}, yolo_raw)

        subprocess.run(
            [
                "node",
                str(ISSUER_CLI),
                "assets",
                "encrypt",
                "--in",
                str(yolo_raw),
                "--product",
                "tfrenzy-ocr",
                "--keys-file",
                str(self.asset_store),
                "--delete-source",
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertFalse(yolo_raw.exists())
        self.assertTrue((self.assets_dir / "tiny_yolo.pt.tfenc").exists())

        self._activate_client(days=30)
        runtime = ShieldRuntime(
            product_id="tfrenzy-ocr",
            keyring_path=self.keyring_path,
            data_dir=self.client_data,
        )
        loaded_yolo = runtime.load_yolo_model(yolo_raw)
        self.assertEqual(loaded_yolo.task, "detect")


if __name__ == "__main__":
    unittest.main()
