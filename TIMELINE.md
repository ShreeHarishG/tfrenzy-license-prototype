# TFrenzy Shield — Project Development Timeline

> Complete milestone history from the initial offline Ed25519 licensing prototype (`v0.1`) to encrypted `.pt` zero-disk PyTorch/YOLO inference, hardware-bound key sealing, folder lockdown, and server-side inference (`v0.25`).

---

## Milestone Overview

| Phase / Version | Date | Key Milestone |
| :--- | :--- | :--- |
| **`v0.1` — Core Offline License Prototype** | 2026-11-26 | Separated `@tfrenzy/shield-core` (verifier), `issuer-cli` (vendor signer), and `protected-demo-app` using Ed25519 signatures. |
| **`v0.2` — Cross-Language & Security Hardening** | 2026-11-26 | Added RFC 8785 JCS canonicalization, `keyId` keyring + revocation, `clock-state.json` anti-rollback, and Python `tfrenzy_shield` SDK. |
| **`v0.21` — Vendor Desktop Studio** | 2026-11-26 | Built local Vendor Studio GUI & `Launch-Vendor-App.cmd` launcher for managing keys and licenses without CLI commands. |
| **`v0.22` — Hikvision-Style Challenge/Response** | 2026-12-01 | Replaced `.json` license transfers with `TFREQ1` -> encrypted `TFLIC2` / `TFRST2` / `TFKEY2` tokens (X25519 + AES-256-GCM + Ed25519) + Streamlit UI. |
| **`v0.23` — Model & Asset Encryption (`Idea 1`)** | 2026-12-08 | Built `TFENC1` chunked AES-256-GCM encryption for `.pt`, `.safetensors`, `.pkl`, images & raw files, sealed `assetKeys` inside `TFLIC2`, and added `ShieldRuntime` zero-disk loading (including Ultralytics YOLO). |
| **`v0.24` — Hardware Binding & Lockdown (`Idea 2`)** | 2026-12-08 | Added Windows DPAPI + hardware fingerprint key sealing, anti-clone checks, encrypted `.py.tfenc` execution in RAM, and `lock-folder` NTFS ACL / Linux `systemd` scripts. |
| **`v0.25` — Memory Guard & Server Inference (`Idea 3`)** | 2026-12-08 | Added `VirtualLock`/`mlock` RAM pinning, anti-debug hooks, ephemeral VRAM flush (`ephemeral_*_model`), and zero-secret server inference (`serve-yolo` + `RemoteInferenceClient`). |
| **Vendor Studio UX & Packaging Polish** | 2026-12-08 | Added native folder/file picker, in-place folder + SDK packaging, redesigned Vendor Studio UI, 2-click Delete controls across keys/products/history, and updated docs. |

---

## Detailed Engineering Log

### 1. Foundation & Cryptographic Core (`2026-11-26`)
* **Offline License Core (`cc1a132`):** Established strict separation between private-key signing (`issuer-cli`) and public-key client verification (`tfrenzy-shield-core`), validated via `protected-demo-app`.
* **Hardening & Python Port (`c069a10`):** Upgraded payloads to strict `schemaVersion: "2.0"` validated with RFC 8785 JCS canonical bytes, added multi-key `keyring.json` revocation, monotonic `clock-state.json` rollback guard, and built the lightweight Python verifier (`tfrenzy_shield`).
* **Vendor GUI (`c25adf0`):** Launched the browser-based desktop Vendor Studio window (`Launch-Vendor-App.cmd`) with key management and license issuance history.

### 2. Offline Challenge/Response & Recovery (`2026-12-01`)
* **Hikvision-Style Flow (`6e1c78c`):**
  - Implemented `TFREQ1` request codes bound to client X25519 keys + single-use `challengeNonce` (`challenge-state.json`).
  - Added Encrypt-then-Sign response tokens: `TFLIC2` (activation), `TFRST2` (single-use local Admin password reset), and `TFKEY2` (offline keyring update/revocation).
  - Seeded bundled `keyring.json` to writable `%LOCALAPPDATA%\tfrenzy-shield\<product>\` and added drop-in `require_licensed_streamlit_ui(...)`.

### 3. Idea 1 — `.pt` Model & Asset Encryption (`2026-12-08`)
* **Authenticated Streaming Cipher (`cf763ae`):**
  - Designed cross-language `TFENC1` binary format (`TFENC001` magic + RFC 8785 header + 4 MiB AES-256-GCM chunks + HKDF-SHA256 per-file DEKs + chunk-index/final-flag AAD binding).
  - Embedded product `assetKeys` directly inside encrypted `TFLIC2` tokens so zero decryption keys sit inside client folders.
  - Built `ShieldRuntime` (`tfrenzy_shield/runtime.py`) to decrypt `.pt.tfenc`, `.safetensors.tfenc`, `.pkl.tfenc`, images, Hugging Face models, and Ultralytics YOLO checkpoints (`load_yolo_model`) strictly in RAM without writing plaintext files to disk, wiping buffers with `ctypes.memset`.
  - Validated live on Ultralytics YOLO human detection (`last.pt.tfenc`).

### 4. Idea 2 & Idea 3 — Anti-Clone, Lockdown & Enterprise Modes (`2026-12-08`)
* **Hardware Binding & Code Protection (`a754e80`):**
  - Replaced plain soft device keys with Windows DPAPI + BIOS/OS hardware fingerprint sealing (`hardware.py`, `win-dpapi-hw` / `hw-aes-gcm`), rejecting cloned disks/AppData with `INSTALLATION_MISMATCH`.
  - Added encrypted Python module/script execution (`run_encrypted_script`, `import_encrypted_module`, `sys.meta_path` hook, `python -m tfrenzy_shield run ...`) so `.py` logic stays encrypted on disk.
  - Added `lock-folder` (`icacls` NTFS ACL lockdown on Windows; `chmod 0700` + `systemd` on Linux) and Cython `build-native` diagnostics/compiler helper.
* **Memory Guard & Zero-Secret Server Inference (`a754e80`):**
  - Added `VirtualLock`/`mlock` RAM page pinning (`mem_guard.py`), debugger detection (`ShieldRuntime.for_production`), and ephemeral RAM/CUDA VRAM cleanup (`ephemeral_torch_model`, `ephemeral_yolo_model`).
  - Built `SecureInferenceServer` (`serve-yolo`) + `RemoteInferenceClient` so untrusted edge machines can run inference with zero `.pt` or `.tfenc` weights stored locally.

### 5. Vendor Studio UX & Asset Packager (`883cc45` + Final Polish, `2026-12-08`)
* Added **Protect Assets** tab in Vendor Studio (`desktop-ui.html`, `desktop-app.ts`, `asset-keys.ts`) with native Windows Explorer folder/file picker, an In-App filesystem browser modal, and 1-click packaging (encrypting in-place + copying `tfrenzy_shield/` and synced `keyring.json` straight into the selected folder).
* Upgraded Vendor Studio layout with live metrics, searchable History, and safe 2-click Delete controls across Signing Keys, Product Asset Keys, and Issued History, plus full documentation updates (`README.md`, `tfrenzy_shield/README.md`, `TIMELINE.md`).

---

## Current Verification Snapshot
* **`@tfrenzy/shield-core`:** 5 test files, 20 tests passing
* **`@tfrenzy/shield-issuer`:** 3 test files, 5 tests passing
* **`protected-demo-app`:** 1 test file, 1 test passing
* **Python `tfrenzy_shield`:** 4 test files, 14 tests passing (cross-language Node/Python licensing, PyTorch/SafeTensors/YOLO RAM loading, DPAPI/hardware clone rejection, encrypted `.py.tfenc` execution, RAM pinning, anti-debug, and server-side inference)
