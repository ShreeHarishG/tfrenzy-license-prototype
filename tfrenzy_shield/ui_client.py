"""Zero-bloat Desktop Client Activation, Password & Recovery UI for any Python app (stdlib only)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Mapping, Optional, Tuple, Union

from .device import get_or_create_installation_id
from .errors import ShieldVerificationError
from .hardware import get_hardware_fingerprint
from .password_state import has_admin_password, set_admin_password, verify_admin_password
from .verifier import (
    activate_with_token,
    create_request_code,
    reset_password_with_token,
    update_keyring_with_token,
    verify_license_file,
)

_CLIENT_UI_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>TFrenzy Shield — App Activation</title>
  <style>
    :root {
      --bg: #F4F6FA;
      --surface: #FFFFFF;
      --subtle: #F8FAFC;
      --border: #E2E8F0;
      --text: #0F172A;
      --muted: #64748B;
      --accent: #4F46E5;
      --accent-hover: #4338CA;
      --accent-soft: #EEF2FF;
      --ok-bg: #ECFDF5;
      --ok-bd: #A7F3D0;
      --ok-tx: #065F46;
      --bad-bg: #FEF2F2;
      --bad-bd: #FECACA;
      --bad-tx: #991B1B;
      --sans: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      --mono: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: var(--sans);
      background:
        radial-gradient(circle at 12% 0%, rgba(99, 102, 241, 0.08), transparent 40%),
        var(--bg);
      color: var(--text);
      -webkit-font-smoothing: antialiased;
    }
    .wrap { max-width: 600px; margin: 32px auto; padding: 0 16px; }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 26px;
      box-shadow: 0 14px 32px -10px rgba(15, 23, 42, 0.08);
    }
    .hdr { display: flex; align-items: center; gap: 12px; margin-bottom: 16px; }
    .badge {
      width: 38px; height: 38px; border-radius: 10px;
      background: linear-gradient(135deg, #4F46E5 0%, #6366F1 100%);
      color: #fff; font-weight: 800; font-size: 16px;
      display: flex; align-items: center; justify-content: center;
    }
    h1 { margin: 0; font-size: 18.5px; letter-spacing: -0.02em; }
    .sub { margin: 2px 0 0; font-size: 12.5px; color: var(--muted); }
    .status-box {
      padding: 11px 14px; border-radius: 10px; font-size: 13px; font-weight: 500;
      margin-bottom: 16px; border: 1px solid var(--border); background: var(--subtle);
    }
    .status-box.ok { background: var(--ok-bg); border-color: var(--ok-bd); color: var(--ok-tx); }
    .status-box.bad { background: var(--bad-bg); border-color: var(--bad-bd); color: var(--bad-tx); }
    .tabs {
      display: grid; grid-template-columns: repeat(3, 1fr); gap: 4px;
      background: #EEF2F7; padding: 4px; border-radius: 10px; margin-bottom: 18px;
    }
    .tab {
      border: none; background: transparent; color: var(--muted);
      font-family: var(--sans); font-size: 12.5px; font-weight: 600;
      padding: 8px; border-radius: 7px; cursor: pointer;
    }
    .tab.active { background: #fff; color: var(--text); box-shadow: 0 1px 3px rgba(15,23,42,0.08); }
    .pane { display: none; }
    .pane.active { display: block; }
    .lbl-row { display: flex; justify-content: space-between; align-items: center; margin: 12px 0 6px; }
    label { font-size: 12.5px; font-weight: 600; color: var(--text); }
    textarea, input[type="password"] {
      width: 100%; font-family: var(--mono); font-size: 12px; color: var(--text);
      border: 1px solid var(--border); border-radius: 9px; padding: 10px 12px;
      background: #fff; outline: none;
    }
    textarea:focus, input:focus { border-color: var(--accent); box-shadow: 0 0 0 3px rgba(79,70,229,0.12); }
    .btn-mini {
      border: 1px solid var(--border); background: var(--subtle); color: var(--text);
      font-family: var(--sans); font-size: 11.5px; font-weight: 600;
      padding: 4px 10px; border-radius: 6px; cursor: pointer;
    }
    .btn-mini:hover { background: #E2E8F0; }
    .btn-cta {
      width: 100%; height: 44px; margin-top: 14px; border: none; border-radius: 10px;
      background: linear-gradient(135deg, #4F46E5 0%, #5B53EE 100%);
      color: #fff; font-family: var(--sans); font-size: 14px; font-weight: 600;
      cursor: pointer; box-shadow: 0 6px 14px rgba(79, 70, 229, 0.22);
    }
    .btn-cta.green { background: linear-gradient(135deg, #059669 0%, #10B981 100%); }
    .feedback { margin-top: 12px; padding: 10px 12px; border-radius: 9px; font-size: 12.5px; display: none; }
    .feedback.ok { display: block; background: var(--ok-bg); border: 1px solid var(--ok-bd); color: var(--ok-tx); }
    .feedback.bad { display: block; background: var(--bad-bg); border: 1px solid var(--bad-bd); color: var(--bad-tx); }
    .meta-foot { margin-top: 14px; font-size: 11.5px; color: var(--muted); display: flex; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="card">
      <div class="hdr">
        <div class="badge">T</div>
        <div>
          <h1>TFrenzy Protected Application</h1>
          <p class="sub" id="prodSub">Product: loading...</p>
        </div>
      </div>

      <div id="statusBox" class="status-box">Checking local license...</div>

      <!-- PASSWORD GATE (when require_password is enabled and already licensed) -->
      <div id="pwSection" style="display:none; margin-bottom:14px;">
        <div id="pwSetupBox" style="display:none;">
          <label>Create Local Admin Password (first-time setup)</label>
          <input id="pwSetup1" type="password" placeholder="At least 4 characters" style="margin-top:6px;" />
          <input id="pwSetup2" type="password" placeholder="Confirm password" style="margin-top:8px;" />
          <button class="btn-cta" onclick="setupPassword()">Save Password &amp; Launch App</button>
        </div>
        <div id="pwLoginBox" style="display:none;">
          <label>Enter Admin Password to Launch</label>
          <input id="pwLoginIn" type="password" placeholder="Password" style="margin-top:6px;" onkeydown="if(event.key==='Enter')loginPassword()" />
          <button class="btn-cta" onclick="loginPassword()">Unlock &amp; Launch App</button>
          <div style="text-align:right; margin-top:8px;">
            <button type="button" class="btn-mini" onclick="showTab('rst')">Forgot Password?</button>
          </div>
        </div>
      </div>

      <div class="tabs">
        <button id="t-act" class="tab active" onclick="showTab('act')">1. Activate</button>
        <button id="t-rst" class="tab" onclick="showTab('rst')">2. Reset Password</button>
        <button id="t-key" class="tab" onclick="showTab('key')">3. Update Keys</button>
      </div>

      <div id="p-act" class="pane active">
        <div class="lbl-row">
          <label>Step 1: Copy Request Code &amp; send to Vendor</label>
          <button type="button" class="btn-mini" onclick="copyReq('reqAct', this)">📋 Copy Code</button>
        </div>
        <textarea id="reqAct" rows="3" readonly></textarea>

        <div class="lbl-row">
          <label>Step 2: Paste Vendor Token (<code>TFLIC2...</code>)</label>
          <button type="button" class="btn-mini" onclick="pasteTok('tokAct')">📥 Paste Clipboard</button>
        </div>
        <textarea id="tokAct" rows="3" placeholder="TFLIC2...."></textarea>
        <button class="btn-cta green" onclick="activateNow()">Activate &amp; Launch App</button>
      </div>

      <div id="p-rst" class="pane">
        <div class="lbl-row">
          <label>Step 1: Password Reset Request Code</label>
          <div style="display:flex; gap:6px;">
            <button type="button" class="btn-mini" onclick="genReq('reset-password', 'reqRst')">New Code</button>
            <button type="button" class="btn-mini" onclick="copyReq('reqRst', this)">📋 Copy</button>
          </div>
        </div>
        <textarea id="reqRst" rows="3" readonly></textarea>

        <div class="lbl-row">
          <label>Step 2: Paste Reset Token (<code>TFRST2...</code>)</label>
          <button type="button" class="btn-mini" onclick="pasteTok('tokRst')">📥 Paste</button>
        </div>
        <textarea id="tokRst" rows="2" placeholder="TFRST2...."></textarea>

        <div class="lbl-row"><label>Step 3: New Admin Password</label></div>
        <input id="newPwIn" type="password" placeholder="At least 4 characters" />
        <button class="btn-cta" onclick="resetPwNow()">Reset Password</button>
      </div>

      <div id="p-key" class="pane">
        <div class="lbl-row">
          <label>Step 1: Keyring Update Code</label>
          <div style="display:flex; gap:6px;">
            <button type="button" class="btn-mini" onclick="genReq('rotate-key', 'reqKey')">New Code</button>
            <button type="button" class="btn-mini" onclick="copyReq('reqKey', this)">📋 Copy</button>
          </div>
        </div>
        <textarea id="reqKey" rows="3" readonly></textarea>

        <div class="lbl-row">
          <label>Step 2: Paste Key Update Token (<code>TFKEY2...</code>)</label>
          <button type="button" class="btn-mini" onclick="pasteTok('tokKey')">📥 Paste</button>
        </div>
        <textarea id="tokKey" rows="3" placeholder="TFKEY2...."></textarea>
        <button class="btn-cta" onclick="updateKeyNow()">Apply Keyring Update</button>
      </div>

      <div id="feedback" class="feedback"></div>

      <div id="launchReadyWrap" style="display:none;">
        <button class="btn-cta green" onclick="launchApp()">✓ License Valid — Launch App Now</button>
      </div>

      <div class="meta-foot">
        <span id="metaInst">Device: ...</span>
        <span id="metaHw">HW: ...</span>
      </div>
    </div>
  </div>

  <script>
    async function api(url, method = "GET", body) {
      const r = await fetch(url, {
        method,
        headers: body ? { "Content-Type": "application/json" } : undefined,
        body: body ? JSON.stringify(body) : undefined,
      });
      return r.json();
    }

    function showTab(name) {
      document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".pane").forEach((p) => p.classList.remove("active"));
      document.getElementById("t-" + name).classList.add("active");
      document.getElementById("p-" + name).classList.add("active");
    }

    function setFeedback(ok, msg) {
      const el = document.getElementById("feedback");
      el.className = "feedback " + (ok ? "ok" : "bad");
      el.textContent = msg;
    }

    async function copyReq(id, btn) {
      const val = document.getElementById(id).value;
      if (!val) return;
      await navigator.clipboard.writeText(val);
      if (btn) {
        const orig = btn.textContent;
        btn.textContent = "✓ Copied";
        setTimeout(() => { btn.textContent = orig; }, 1600);
      }
    }

    async function pasteTok(id) {
      try {
        const txt = await navigator.clipboard.readText();
        if (txt) document.getElementById(id).value = txt.trim();
      } catch {
        document.getElementById(id).focus();
      }
    }

    async function genReq(action, targetId) {
      const r = await api("/api/request-code", "POST", { action });
      if (r.ok) document.getElementById(targetId).value = r.code;
    }

    async function refreshStatus() {
      const s = await api("/api/status");
      document.getElementById("prodSub").textContent = "Product: " + s.productId;
      document.getElementById("metaInst").textContent = "ID: " + s.installationId;
      document.getElementById("metaHw").textContent = "HW: " + s.hardwareId.slice(0, 14) + "...";

      const box = document.getElementById("statusBox");
      const pwSection = document.getElementById("pwSection");
      const pwSetup = document.getElementById("pwSetupBox");
      const pwLogin = document.getElementById("pwLoginBox");
      const launchWrap = document.getElementById("launchReadyWrap");

      if (s.valid) {
        box.className = "status-box ok";
        box.textContent = "✓ Licensed until " + s.license.expiresAt.slice(0, 10);
        if (s.requirePassword && !s.unlocked) {
          pwSection.style.display = "block";
          pwSetup.style.display = s.hasPassword ? "none" : "block";
          pwLogin.style.display = s.hasPassword ? "block" : "none";
          launchWrap.style.display = "none";
        } else {
          pwSection.style.display = "none";
          launchWrap.style.display = "block";
        }
      } else {
        box.className = "status-box bad";
        box.textContent = s.code + ": " + s.message;
        pwSection.style.display = "none";
        launchWrap.style.display = "none";
        if (!document.getElementById("reqAct").value) {
          await genReq("activate", "reqAct");
        }
      }
    }

    async function activateNow() {
      const token = document.getElementById("tokAct").value.trim();
      const r = await api("/api/activate", "POST", { token });
      if (r.ok) {
        setFeedback(true, "✓ Activated! Launching application...");
        await refreshStatus();
        if (r.readyToLaunch) {
          await launchApp();
        }
      } else {
        setFeedback(false, (r.code || "ERROR") + ": " + r.message);
      }
    }

    async function setupPassword() {
      const p1 = document.getElementById("pwSetup1").value;
      const p2 = document.getElementById("pwSetup2").value;
      if (p1.length < 4) return setFeedback(false, "Password must be at least 4 characters.");
      if (p1 !== p2) return setFeedback(false, "Passwords do not match.");
      const r = await api("/api/password/setup", "POST", { password: p1 });
      if (r.ok) {
        setFeedback(true, "Password saved! Launching...");
        await launchApp();
      } else setFeedback(false, r.error);
    }

    async function loginPassword() {
      const pw = document.getElementById("pwLoginIn").value;
      const r = await api("/api/password/login", "POST", { password: pw });
      if (r.ok) {
        setFeedback(true, "Unlocked! Launching...");
        await launchApp();
      } else setFeedback(false, r.error || "Incorrect password.");
    }

    async function resetPwNow() {
      const token = document.getElementById("tokRst").value.trim();
      const newPassword = document.getElementById("newPwIn").value;
      const r = await api("/api/password/reset", "POST", { token, newPassword });
      if (r.ok) {
        setFeedback(true, r.message);
        await refreshStatus();
      } else setFeedback(false, r.code + ": " + r.message);
    }

    async function updateKeyNow() {
      const token = document.getElementById("tokKey").value.trim();
      const r = await api("/api/keyring/update", "POST", { token });
      if (r.ok) {
        setFeedback(true, r.message);
        await refreshStatus();
      } else setFeedback(false, r.code + ": " + r.message);
    }

    async function launchApp() {
      await api("/api/launch", "POST", {});
      document.body.innerHTML =
        '<div style="max-width:480px;margin:80px auto;padding:28px;background:#fff;border-radius:16px;border:1px solid #E2E8F0;text-align:center;font-family:sans-serif;">' +
        '<h2 style="margin:0 0 8px;color:#065F46;">✓ App Unlocked</h2>' +
        '<p style="color:#64748B;font-size:14px;">Your application is launching. You can close this window.</p></div>';
    }

    refreshStatus();
  </script>
</body>
</html>
"""


def _find_app_browser() -> Optional[str]:
    if sys.platform.startswith("win"):
        candidates = [
            Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
            / "Microsoft"
            / "Edge"
            / "Application"
            / "msedge.exe",
            Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
            / "Microsoft"
            / "Edge"
            / "Application"
            / "msedge.exe",
            Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
            / "Google"
            / "Chrome"
            / "Application"
            / "chrome.exe",
            Path(os.environ.get("LOCALAPPDATA", ""))
            / "Google"
            / "Chrome"
            / "Application"
            / "chrome.exe",
        ]
        for p in candidates:
            if p.exists():
                return str(p)
    elif sys.platform == "darwin":
        for p_str in (
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        ):
            if Path(p_str).exists():
                return p_str
    return None


def _open_client_window(url: str) -> None:
    browser = _find_app_browser()
    if browser:
        try:
            subprocess.Popen(
                [browser, f"--app={url}", "--window-size=660,720"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return
        except Exception:
            pass
    webbrowser.open(url)


def create_client_ui_server(
    *,
    product_id: str,
    keyring: Optional[Mapping[str, Union[str, Mapping[str, Any]]]] = None,
    keyring_path: Optional[Union[str, Path]] = None,
    license_path: Optional[Union[str, Path]] = None,
    data_dir: Optional[Union[str, Path]] = None,
    require_password: bool = False,
    port: int = 0,
) -> Tuple[ThreadingHTTPServer, threading.Event]:
    """Creates a tiny stdlib HTTP UI server for offline client activation, password & recovery."""
    done_event = threading.Event()
    session_state = {"unlocked": False}

    class _ClientUiHandler(BaseHTTPRequestHandler):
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

        def _read_json(self) -> Dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0:
                return {}
            return json.loads(self.rfile.read(length).decode("utf-8"))

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/":
                raw = _CLIENT_UI_HTML.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return

            if self.path == "/api/status":
                res = verify_license_file(
                    license_path,
                    keyring=keyring,
                    keyring_path=keyring_path,
                    expected_product_id=product_id,
                    data_dir=data_dir,
                )
                self._send_json(
                    200,
                    {
                        "valid": res.valid,
                        "code": res.code,
                        "message": res.message,
                        "license": res.license,
                        "productId": product_id,
                        "installationId": get_or_create_installation_id(
                            product_id=product_id, data_dir=data_dir
                        ),
                        "hardwareId": get_hardware_fingerprint(),
                        "requirePassword": require_password,
                        "hasPassword": has_admin_password(
                            product_id=product_id, data_dir=data_dir
                        ),
                        "unlocked": session_state["unlocked"],
                    },
                )
                return

            self._send_json(404, {"ok": False, "error": "Not found"})

        def do_POST(self) -> None:  # noqa: N802
            try:
                body = self._read_json()

                if self.path == "/api/request-code":
                    action = str(body.get("action", "activate"))
                    code = create_request_code(
                        action=action, product_id=product_id, data_dir=data_dir
                    )
                    self._send_json(200, {"ok": True, "code": code})
                    return

                if self.path == "/api/activate":
                    token = str(body.get("token", ""))
                    res = activate_with_token(
                        token,
                        keyring=keyring,
                        keyring_path=keyring_path,
                        expected_product_id=product_id,
                        data_dir=data_dir,
                    )
                    ready = bool(
                        res.valid and (not require_password or session_state["unlocked"])
                    )
                    self._send_json(
                        200,
                        {
                            "ok": res.valid,
                            "code": res.code,
                            "message": res.message,
                            "readyToLaunch": ready,
                        },
                    )
                    return

                if self.path == "/api/password/setup":
                    pw = str(body.get("password", ""))
                    if len(pw) < 4:
                        self._send_json(400, {"ok": False, "error": "Minimum 4 characters."})
                        return
                    set_admin_password(pw, product_id=product_id, data_dir=data_dir)
                    session_state["unlocked"] = True
                    self._send_json(200, {"ok": True})
                    return

                if self.path == "/api/password/login":
                    pw = str(body.get("password", ""))
                    ok = verify_admin_password(pw, product_id=product_id, data_dir=data_dir)
                    if ok:
                        session_state["unlocked"] = True
                        self._send_json(200, {"ok": True})
                    else:
                        self._send_json(401, {"ok": False, "error": "Incorrect password."})
                    return

                if self.path == "/api/password/reset":
                    token = str(body.get("token", ""))
                    new_pw = str(body.get("newPassword", ""))
                    ok, code, msg = reset_password_with_token(
                        token,
                        new_pw,
                        keyring=keyring,
                        keyring_path=keyring_path,
                        expected_product_id=product_id,
                        data_dir=data_dir,
                    )
                    if ok:
                        session_state["unlocked"] = True
                    self._send_json(200, {"ok": ok, "code": code, "message": msg})
                    return

                if self.path == "/api/keyring/update":
                    token = str(body.get("token", ""))
                    ok, code, msg = update_keyring_with_token(
                        token,
                        keyring_path=keyring_path,
                        expected_product_id=product_id,
                        data_dir=data_dir,
                    )
                    self._send_json(200, {"ok": ok, "code": code, "message": msg})
                    return

                if self.path == "/api/launch":
                    res = verify_license_file(
                        license_path,
                        keyring=keyring,
                        keyring_path=keyring_path,
                        expected_product_id=product_id,
                        data_dir=data_dir,
                    )
                    if not res.valid:
                        self._send_json(400, {"ok": False, "error": res.message})
                        return
                    if require_password and not session_state["unlocked"]:
                        self._send_json(400, {"ok": False, "error": "Admin password unlock required."})
                        return
                    self._send_json(200, {"ok": True})
                    done_event.set()
                    return

                self._send_json(404, {"ok": False, "error": "Not found"})
            except Exception as exc:
                self._send_json(500, {"ok": False, "error": str(exc)})

    server = ThreadingHTTPServer(("127.0.0.1", port), _ClientUiHandler)
    return server, done_event


def require_licensed_client_ui(
    *,
    product_id: str,
    keyring: Optional[Mapping[str, Union[str, Mapping[str, Any]]]] = None,
    keyring_path: Optional[Union[str, Path]] = None,
    license_path: Optional[Union[str, Path]] = None,
    data_dir: Optional[Union[str, Path]] = None,
    require_password: bool = False,
    open_browser: bool = True,
    always_show_ui: bool = False,
) -> Dict[str, Any]:
    """
    Zero-bloat automatic activation & unlock gate for ANY Python app (CLI, OpenCV, YOLO, FastAPI):
    - If already licensed (and no password prompt needed), returns immediately with zero UI overhead.
    - Otherwise opens the Client Activation GUI window, blocks until activated, shuts down the UI
      server immediately to free memory, and returns the verified license payload.
    """
    if not always_show_ui:
        res = verify_license_file(
            license_path,
            keyring=keyring,
            keyring_path=keyring_path,
            expected_product_id=product_id,
            data_dir=data_dir,
        )
        if res.valid and res.license is not None and not require_password:
            return res.license

    server, done_event = create_client_ui_server(
        product_id=product_id,
        keyring=keyring,
        keyring_path=keyring_path,
        license_path=license_path,
        data_dir=data_dir,
        require_password=require_password,
    )
    actual_port = server.server_address[1]
    url = f"http://127.0.0.1:{actual_port}"
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    print(f"[TFrenzy Shield] Client Activation UI opened at {url}")
    if open_browser:
        _open_client_window(url)

    try:
        done_event.wait()
    except KeyboardInterrupt as exc:
        raise ShieldVerificationError("LICENSE_FILE_NOT_FOUND", "Activation cancelled by user.") from exc
    finally:
        server.shutdown()
        server.server_close()
        srv_thread.join(timeout=2)

    final_res = verify_license_file(
        license_path,
        keyring=keyring,
        keyring_path=keyring_path,
        expected_product_id=product_id,
        data_dir=data_dir,
    )
    if not final_res.valid or final_res.license is None:
        raise ShieldVerificationError(final_res.code, final_res.message, final_res.details)
    return final_res.license
