"""Zero-secret client / server-side inference gateway (v0.25, zero extra dependencies)."""

from __future__ import annotations

import base64
import hmac
import json
import secrets
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Tuple, Union

from .errors import ShieldVerificationError
from .runtime import ShieldRuntime


def create_inference_server(
    predict_fn: Callable[[Dict[str, Any]], Dict[str, Any]],
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    api_token: Optional[str] = None,
    runtime: Optional[ShieldRuntime] = None,
    max_body_bytes: int = 16 * 1024 * 1024,
) -> Tuple[ThreadingHTTPServer, str]:
    """
    Creates a threaded HTTP inference server.
    Models stay strictly in server RAM; untrusted clients never receive `.pt` or `.tfenc` bytes.
    Returns `(server, active_bearer_token)`.
    """
    bearer = api_token.strip() if api_token and api_token.strip() else secrets.token_urlsafe(32)

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, status: int, body: Dict[str, Any]) -> None:
            raw = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/health":
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "productId": runtime.product_id if runtime else None,
                        "mode": "server-side-inference",
                    },
                )
                return
            self._send_json(404, {"ok": False, "error": "Not found"})

        def do_POST(self) -> None:  # noqa: N802
            if self.path != "/predict":
                self._send_json(404, {"ok": False, "error": "Not found"})
                return

            auth_hdr = self.headers.get("Authorization", "")
            expected = f"Bearer {bearer}"
            if not hmac.compare_digest(auth_hdr.encode("utf-8"), expected.encode("utf-8")):
                self._send_json(401, {"ok": False, "error": "Unauthorized"})
                return

            try:
                content_len = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, {"ok": False, "error": "Invalid Content-Length"})
                return
            if content_len <= 0 or content_len > max_body_bytes:
                self._send_json(413, {"ok": False, "error": "Payload size out of bounds"})
                return

            try:
                payload = json.loads(self.rfile.read(content_len).decode("utf-8"))
                if not isinstance(payload, dict):
                    raise ValueError("Request JSON must be an object.")
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": f"Malformed JSON: {exc}"})
                return

            if runtime is not None:
                try:
                    runtime.require_active(require_asset_keys=False)
                except ShieldVerificationError as exc:
                    self._send_json(403, {"ok": False, "code": exc.code, "error": exc.message})
                    return

            try:
                result = predict_fn(payload)
                self._send_json(200, {"ok": True, "result": result})
            except Exception as exc:
                self._send_json(500, {"ok": False, "error": str(exc)})

    server = ThreadingHTTPServer((host, port), _Handler)
    return server, bearer


def build_yolo_predict_fn(
    yolo_model: Any,
    *,
    default_conf: float = 0.35,
    default_imgsz: int = 640,
) -> Callable[[Dict[str, Any]], Dict[str, Any]]:
    """Wraps an already-loaded Ultralytics YOLO model into a JSON `/predict` handler."""
    import io
    from PIL import Image

    def _predict(payload: Dict[str, Any]) -> Dict[str, Any]:
        img_b64 = payload.get("imageB64")
        if not isinstance(img_b64, str) or not img_b64:
            raise ValueError("Expected base64 'imageB64' field.")
        img_bytes = base64.b64decode(img_b64)
        conf = float(payload.get("conf", default_conf))
        imgsz = int(payload.get("imgsz", default_imgsz))

        img = Image.open(io.BytesIO(img_bytes)).convert("RGB")
        res = yolo_model.predict(img, conf=conf, imgsz=imgsz, verbose=False)
        detections = []
        boxes = res[0].boxes
        if boxes is not None and len(boxes) > 0:
            xyxys = boxes.xyxy.cpu().tolist()
            confs = boxes.conf.cpu().tolist()
            clss = boxes.cls.int().cpu().tolist()
            for xyxy, score, cls_id in zip(xyxys, confs, clss):
                detections.append(
                    {
                        "xyxy": [round(float(v), 2) for v in xyxy],
                        "conf": round(float(score), 4),
                        "cls": int(cls_id),
                    }
                )
        return {"count": len(detections), "detections": detections}

    return _predict


def start_yolo_inference_server(
    weights_path: Union[str, Path],
    *,
    product_id: str,
    host: str = "127.0.0.1",
    port: int = 8765,
    api_token: Optional[str] = None,
    keyring_path: Optional[Union[str, Path]] = None,
    license_path: Optional[Union[str, Path]] = None,
    data_dir: Optional[Union[str, Path]] = None,
) -> Tuple[ThreadingHTTPServer, str]:
    """
    Loads an encrypted YOLO `.pt.tfenc` model strictly in server RAM and starts
    the zero-secret remote inference server.
    """
    runtime = ShieldRuntime.for_production(
        product_id=product_id,
        keyring_path=keyring_path,
        license_path=license_path,
        data_dir=data_dir,
    )
    yolo = runtime.load_yolo_model(weights_path)
    return create_inference_server(
        build_yolo_predict_fn(yolo),
        host=host,
        port=port,
        api_token=api_token,
        runtime=runtime,
    )


class RemoteInferenceClient:
    """
    Thin zero-secret client: sends inputs over HTTP(S) to a protected SecureInferenceServer.
    Zero `.pt` weights, `.tfenc` assets, or asset keys exist on the client machine.
    """

    def __init__(
        self,
        base_url: str,
        *,
        api_token: str,
        timeout_seconds: float = 30.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_token = api_token
        self.timeout_seconds = timeout_seconds

    def health(self) -> Dict[str, Any]:
        req = urllib.request.Request(f"{self.base_url}/health", method="GET")
        with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def predict(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        body = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/predict",
            data=body,
            method="POST",
            headers={
                "Content-Type": "application/json; charset=utf-8",
                "Authorization": f"Bearer {self.api_token}",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                parsed = json.loads(resp.read().decode("utf-8"))
                return parsed["result"]
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="ignore")
            raise RuntimeError(f"Inference server error ({exc.code}): {err_body}") from exc

    def predict_image_bytes(
        self,
        image_bytes: bytes,
        *,
        conf: float = 0.35,
        imgsz: int = 640,
    ) -> Dict[str, Any]:
        return self.predict(
            {
                "imageB64": base64.b64encode(image_bytes).decode("ascii"),
                "conf": conf,
                "imgsz": imgsz,
            }
        )
