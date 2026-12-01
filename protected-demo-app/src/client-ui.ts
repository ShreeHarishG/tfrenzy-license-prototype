import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import http, { type IncomingMessage, type ServerResponse } from "node:http";
import path from "node:path";
import { ShieldClient } from "@tfrenzy/shield-core";

const CLIENT_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>TFrenzy Protected App — Activation &amp; Recovery</title>
  <style>
    * { box-sizing: border-box; }
    body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #f1f5f9; color: #0f172a; }
    .wrap { max-width: 780px; margin: 24px auto; padding: 0 16px; }
    .card { background: #fff; border: 1px solid #dbe3ee; border-radius: 10px; padding: 18px; margin-bottom: 14px; }
    h1 { margin: 0 0 6px; font-size: 18px; }
    .sub { margin: 0 0 12px; font-size: 13px; color: #475569; }
    .banner { padding: 10px 12px; border-radius: 7px; font-size: 13px; margin-bottom: 12px; }
    .ok { background: #dcfce7; color: #15803d; border: 1px solid #86efac; }
    .bad { background: #fee2e2; color: #b91c1c; border: 1px solid #fca5a5; }
    .tabs { display: flex; gap: 8px; margin-bottom: 12px; }
    .tab { padding: 8px 12px; border-radius: 7px; border: 1px solid #dbe3ee; background: #f8fafc; font-weight: 600; cursor: pointer; }
    .tab.active { background: #0f766e; color: #fff; border-color: #0f766e; }
    .pane { display: none; }
    .pane.active { display: block; }
    label { display: block; font-size: 12px; font-weight: 600; margin: 8px 0 4px; }
    textarea, input { width: 100%; padding: 8px 10px; border: 1px solid #dbe3ee; border-radius: 6px; font-family: ui-monospace, monospace; font-size: 12px; }
    button.btn { margin-top: 10px; padding: 8px 14px; border-radius: 7px; border: none; background: #0f766e; color: #fff; font-weight: 600; cursor: pointer; }
    button.sec { background: #334155; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="card">
      <h1>TFrenzy Protected App — Client License &amp; Recovery</h1>
      <p class="sub">Copy your short Request Code to Vendor Studio, then paste the encrypted response token below.</p>
      <div id="status" class="banner">Checking license...</div>
      <div class="tabs">
        <button id="t-act" class="tab active" onclick="showTab('act')">1. Activate License</button>
        <button id="t-rst" class="tab" onclick="showTab('rst')">2. Forgot Password</button>
        <button id="t-key" class="tab" onclick="showTab('key')">3. Update Keys</button>
      </div>

      <div id="p-act" class="pane active">
        <label>Step A: Copy this Request Code (<code>TFREQ1...</code>) and send to Vendor</label>
        <textarea id="reqAct" rows="3" readonly></textarea>
        <button class="btn sec" onclick="genReq('activate', 'reqAct')">New Activation Request Code</button>
        <label>Step B: Paste Vendor Activation Token (<code>TFLIC2...</code>)</label>
        <textarea id="tokAct" rows="3" placeholder="TFLIC2...."></textarea>
        <button class="btn" onclick="activate()">Activate Offline</button>
      </div>

      <div id="p-rst" class="pane">
        <label>Step A: Generate 1-Time Password Reset Code (<code>TFREQ1...</code>)</label>
        <textarea id="reqRst" rows="3" readonly></textarea>
        <button class="btn sec" onclick="genReq('reset-password', 'reqRst')">Generate Reset Request Code</button>
        <label>Step B: Paste Vendor Reset Token (<code>TFRST2...</code>)</label>
        <textarea id="tokRst" rows="3" placeholder="TFRST2...."></textarea>
        <label>Step C: New Admin Password</label>
        <input id="newPw" type="password" placeholder="At least 4 characters" />
        <button class="btn" onclick="resetPw()">Reset Password</button>
      </div>

      <div id="p-key" class="pane">
        <label>Step A: Generate Key Update Code (<code>TFREQ1...</code>)</label>
        <textarea id="reqKey" rows="3" readonly></textarea>
        <button class="btn sec" onclick="genReq('rotate-key', 'reqKey')">Generate Key Update Code</button>
        <label>Step B: Paste Vendor Key Update Token (<code>TFKEY2...</code>)</label>
        <textarea id="tokKey" rows="3" placeholder="TFKEY2...."></textarea>
        <button class="btn" onclick="updateKey()">Apply Keyring Update</button>
      </div>
      <div id="msg" class="banner" style="display:none; margin-top:12px;"></div>
    </div>
  </div>
  <script>
    async function api(url, method="GET", body) {
      const r = await fetch(url, { method, headers: body ? {"Content-Type":"application/json"} : undefined, body: body ? JSON.stringify(body) : undefined });
      return r.json();
    }
    function showTab(name) {
      document.querySelectorAll(".tab").forEach(b => b.classList.remove("active"));
      document.querySelectorAll(".pane").forEach(p => p.classList.remove("active"));
      document.getElementById("t-" + name).classList.add("active");
      document.getElementById("p-" + name).classList.add("active");
    }
    async function refresh() {
      const s = await api("/api/status");
      const el = document.getElementById("status");
      if (s.verification.valid) {
        el.className = "banner ok";
        el.textContent = "UNLOCKED — Product: " + s.verification.license.productId + " | Expires: " + s.verification.license.expiresAt.slice(0, 10) + " | Admin Password Set: " + s.hasPassword;
      } else {
        el.className = "banner bad";
        el.textContent = "LOCKED (" + s.verification.code + "): " + s.verification.message;
      }
      if (!document.getElementById("reqAct").value) await genReq("activate", "reqAct");
    }
    async function genReq(action, targetId) {
      const res = await api("/api/request-code", "POST", { action });
      document.getElementById(targetId).value = res.requestCode;
    }
    function showMsg(ok, text) {
      const m = document.getElementById("msg");
      m.style.display = "block";
      m.className = "banner " + (ok ? "ok" : "bad");
      m.textContent = text;
    }
    async function activate() {
      const res = await api("/api/activate", "POST", { token: document.getElementById("tokAct").value });
      showMsg(res.valid, res.valid ? "Activated successfully!" : res.code + ": " + res.message);
      refresh();
    }
    async function resetPw() {
      const res = await api("/api/reset-password", "POST", { token: document.getElementById("tokRst").value, newPassword: document.getElementById("newPw").value });
      showMsg(res.ok, res.ok ? "Password updated successfully!" : res.code + ": " + res.message);
      refresh();
    }
    async function updateKey() {
      const res = await api("/api/update-keyring", "POST", { token: document.getElementById("tokKey").value });
      showMsg(res.ok, res.ok ? "Updated keys: " + res.updatedKeys.join(", ") : res.code + ": " + res.message);
      refresh();
    }
    refresh();
  </script>
</body>
</html>`;

async function readJson(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  for await (const c of req) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  return raw ? (JSON.parse(raw) as Record<string, unknown>) : {};
}

function sendJson(res: ServerResponse, status: number, data: unknown): void {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(data));
}

export function createClientUiServer(shield: ShieldClient) {
  return http.createServer(async (req, res) => {
    const urlPath = (req.url ?? "/").split("?")[0];
    const method = req.method ?? "GET";

    try {
      if (method === "GET" && urlPath === "/") {
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(CLIENT_HTML);
        return;
      }
      if (method === "GET" && urlPath === "/api/status") {
        const verification = await shield.verifyLicense();
        const hasPassword = await shield.hasAdminPassword();
        sendJson(res, 200, { verification, hasPassword });
        return;
      }
      if (method === "POST" && urlPath === "/api/request-code") {
        const body = await readJson(req);
        const action =
          body.action === "reset-password" || body.action === "rotate-key"
            ? body.action
            : "activate";
        const requestCode = await shield.createRequestCode(action);
        sendJson(res, 200, { ok: true, requestCode });
        return;
      }
      if (method === "POST" && urlPath === "/api/activate") {
        const body = await readJson(req);
        const token = typeof body.token === "string" ? body.token : "";
        const result = await shield.activateWithToken(token);
        sendJson(res, 200, result);
        return;
      }
      if (method === "POST" && urlPath === "/api/reset-password") {
        const body = await readJson(req);
        const token = typeof body.token === "string" ? body.token : "";
        const newPassword =
          typeof body.newPassword === "string" ? body.newPassword : "";
        const result = await shield.resetPasswordWithToken(token, newPassword);
        sendJson(res, 200, result);
        return;
      }
      if (method === "POST" && urlPath === "/api/update-keyring") {
        const body = await readJson(req);
        const token = typeof body.token === "string" ? body.token : "";
        const result = await shield.updateKeyringWithToken(token);
        sendJson(res, 200, result);
        return;
      }
      sendJson(res, 404, { error: "Not found" });
    } catch (err) {
      sendJson(res, 500, {
        error: err instanceof Error ? err.message : String(err),
      });
    }
  });
}

export function launchClientWindow(url: string, dataDir: string): void {
  const candidates =
    process.platform === "win32"
      ? [
          path.join(
            process.env["ProgramFiles(x86)"] ?? "C:\\Program Files (x86)",
            "Microsoft\\Edge\\Application\\msedge.exe",
          ),
          path.join(
            process.env.ProgramFiles ?? "C:\\Program Files",
            "Google\\Chrome\\Application\\chrome.exe",
          ),
        ]
      : [];
  const bin = candidates.find((p) => existsSync(p));
  if (!bin) return;
  const child = spawn(
    bin,
    [
      `--app=${url}`,
      "--window-size=840,700",
      `--user-data-dir=${path.join(dataDir, "client-ui-profile")}`,
      "--no-first-run",
    ],
    { detached: true, stdio: "ignore" },
  );
  child.unref();
}
