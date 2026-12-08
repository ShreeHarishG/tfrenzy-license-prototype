"""Tests for Idea 3 (v0.25): RAM pinning, anti-debug, ephemeral unload & server-side inference."""

import io
import json
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path

import torch
import torch.nn as nn
from PIL import Image
from ultralytics import YOLO

from tfrenzy_shield import (
    RemoteInferenceClient,
    ShieldRuntime,
    ShieldVerificationError,
    activate_with_token,
    create_client_ui_server,
    create_request_code,
    detect_debugger,
    encrypt_asset_file,
    generate_asset_key_b64,
    pin_bytearray,
    pinned_secret_buffer,
    start_yolo_inference_server,
    unpin_bytearray,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
ISSUER_CLI = REPO_ROOT / "issuer-cli" / "dist" / "src" / "cli.js"


class _TinyLinear(nn.Module):
    def __init__(self) -> None:
        super().__init__()
        self.fc = nn.Linear(4, 2)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.fc(x)


class TestEnterpriseV025(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmp.name)
        self.keys_dir = self.tmp_path / "keys"
        self.keyring_path = self.keys_dir / "keyring.json"
        self.data_dir = self.tmp_path / "client-data"
        self.app_dir = self.tmp_path / "app"
        self.app_dir.mkdir(parents=True, exist_ok=True)
        self.asset_key = generate_asset_key_b64()

        subprocess.run(
            [
                "node",
                str(ISSUER_CLI),
                "keys",
                "generate",
                "--key-id",
                "k-ent-1",
                "--out-dir",
                str(self.keys_dir),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        req = create_request_code(
            action="activate",
            product_id="tfrenzy-ent",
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
                str(self.keys_dir / "k-ent-1.private.pem"),
                "--key-id",
                "k-ent-1",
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
            expected_product_id="tfrenzy-ent",
            data_dir=self.data_dir,
        )
        self.assertTrue(res.valid, msg=res.message)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_memory_pinning_and_wipe(self) -> None:
        buf = bytearray(b"SENSITIVE_KEY_MATERIAL_" * 10)
        if sys.platform.startswith("win"):
            pinned = pin_bytearray(buf)
            self.assertTrue(pinned)
            self.assertTrue(unpin_bytearray(buf))

        with pinned_secret_buffer(buf) as b:
            self.assertGreater(len(b), 0)
        self.assertTrue(all(x == 0 for x in buf))

    def test_anti_debug_blocks_trace_hooks_when_enabled(self) -> None:
        runtime = ShieldRuntime(
            product_id="tfrenzy-ent",
            keyring_path=self.keyring_path,
            data_dir=self.data_dir,
            anti_debug=True,
        )
        # Normal execution without trace passes
        self.assertTrue(runtime.require_active().valid)

        def _dummy_trace(frame, event, arg):
            return _dummy_trace

        sys.settrace(_dummy_trace)
        try:
            self.assertIsNotNone(detect_debugger())
            with self.assertRaises(ShieldVerificationError) as ctx:
                runtime.require_active()
            self.assertEqual(ctx.exception.code, "DEBUGGER_DETECTED")
        finally:
            sys.settrace(None)

    def test_ephemeral_torch_and_yolo_contexts_and_zero_secret_server(self) -> None:
        # 1. Ephemeral PyTorch model context
        pt_raw = self.app_dir / "tiny_linear.pt"
        pt_enc = self.app_dir / "tiny_linear.pt.tfenc"
        m = _TinyLinear()
        torch.save(m.state_dict(), pt_raw)
        encrypt_asset_file(
            pt_raw,
            pt_enc,
            product_id="tfrenzy-ent",
            key_id="ak-1",
            master_key_b64=self.asset_key,
        )
        pt_raw.unlink()

        prod_rt = ShieldRuntime.for_production(
            product_id="tfrenzy-ent",
            keyring_path=self.keyring_path,
            data_dir=self.data_dir,
        )
        x = torch.tensor([[1.0, 2.0, 3.0, 4.0]])
        with prod_rt.ephemeral_torch_model(pt_raw, model_factory=_TinyLinear) as ephemeral_m:
            with torch.no_grad():
                out = ephemeral_m(x)
                self.assertEqual(tuple(out.shape), (1, 2))

        # 2. Ephemeral YOLO + Zero-Secret Inference Server
        yolo_raw = self.app_dir / "srv_yolo.pt"
        yolo_enc = self.app_dir / "srv_yolo.pt.tfenc"
        y_init = YOLO("yolo11n.yaml")
        torch.save({"model": y_init.model}, yolo_raw)
        encrypt_asset_file(
            yolo_raw,
            yolo_enc,
            product_id="tfrenzy-ent",
            key_id="ak-1",
            master_key_b64=self.asset_key,
        )
        yolo_raw.unlink()

        with prod_rt.ephemeral_yolo_model(yolo_raw) as eph_y:
            self.assertEqual(eph_y.task, "detect")

        server, bearer = start_yolo_inference_server(
            yolo_raw,
            product_id="tfrenzy-ent",
            host="127.0.0.1",
            port=0,
            keyring_path=self.keyring_path,
            data_dir=self.data_dir,
        )
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()

        try:
            client = RemoteInferenceClient(f"http://127.0.0.1:{port}", api_token=bearer)
            h = client.health()
            self.assertTrue(h["ok"])
            self.assertEqual(h["productId"], "tfrenzy-ent")

            img_buf = io.BytesIO()
            Image.new("RGB", (64, 64), color=(120, 120, 120)).save(img_buf, format="PNG")
            pred = client.predict_image_bytes(img_buf.getvalue(), conf=0.5, imgsz=64)
            self.assertIn("count", pred)
            self.assertIn("detections", pred)

            bad_client = RemoteInferenceClient(f"http://127.0.0.1:{port}", api_token="wrong-token")
            with self.assertRaises(RuntimeError) as bad_ctx:
                bad_client.predict_image_bytes(img_buf.getvalue())
            self.assertIn("401", str(bad_ctx.exception))
        finally:
            server.shutdown()
            server.server_close()
            t.join(timeout=2)

    def test_zero_bloat_client_ui_and_for_app_fast_path(self) -> None:
        fresh_data_dir = self.tmp_path / "fresh-ui-client"
        server, done_event = create_client_ui_server(
            product_id="tfrenzy-ent",
            keyring_path=self.keyring_path,
            data_dir=fresh_data_dir,
            require_password=True,
        )
        port = server.server_address[1]
        base = f"http://127.0.0.1:{port}"
        srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
        srv_thread.start()

        def _req(path: str, payload: dict | None = None) -> dict:
            data = json.dumps(payload).encode("utf-8") if payload is not None else None
            r = urllib.request.Request(
                f"{base}{path}",
                data=data,
                method="POST" if data is not None else "GET",
                headers={"Content-Type": "application/json"} if data is not None else {},
            )
            with urllib.request.urlopen(r, timeout=5) as resp:
                return json.loads(resp.read().decode("utf-8"))

        try:
            st0 = _req("/api/status")
            self.assertFalse(st0["valid"])

            req_res = _req("/api/request-code", {"action": "activate"})
            self.assertTrue(req_res["ok"])
            req_code = req_res["code"]

            tok = subprocess.run(
                [
                    "node",
                    str(ISSUER_CLI),
                    "token",
                    "issue",
                    "--request",
                    req_code,
                    "--private-key",
                    str(self.keys_dir / "k-ent-1.private.pem"),
                    "--key-id",
                    "k-ent-1",
                    "--days",
                    "30",
                    "--asset-key",
                    f"ak-1={self.asset_key}",
                ],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()

            act_res = _req("/api/activate", {"token": tok})
            self.assertTrue(act_res["ok"])
            self.assertFalse(act_res["readyToLaunch"])  # Password still required

            pw_res = _req("/api/password/setup", {"password": "myPass99"})
            self.assertTrue(pw_res["ok"])

            launch_res = _req("/api/launch", {})
            self.assertTrue(launch_res["ok"])
            self.assertTrue(done_event.wait(timeout=2))
        finally:
            server.shutdown()
            server.server_close()
            srv_thread.join(timeout=2)

        # Now already licensed -> for_app returns immediately with zero UI opened
        rt = ShieldRuntime.for_app(
            product_id="tfrenzy-ent",
            keyring_path=self.keyring_path,
            data_dir=fresh_data_dir,
            require_password=False,
            open_browser=False,
        )
        self.assertTrue(rt.require_active().valid)


if __name__ == "__main__":
    unittest.main()
