# TFrenzy Shield — Offline Licensing, Model Encryption & Runtime Protection (`v0.25`)

**TFrenzy Shield** provides hardware-bound offline licensing, chunked **AES-256-GCM** encryption for `.pt` / `.safetensors` / `.pkl` / images / raw files / `.py` scripts, zero-disk in-memory PyTorch & YOLO loading, OS production folder lockdown, and a zero-secret server-side inference gateway.

---

## Core Capabilities

- **Hikvision-Style Offline Activation & Recovery (`v0.22`):**
  - Client generates a copyable Request Code (`TFREQ1...` carrying its X25519 public key + single-use `challengeNonce`).
  - Vendor Studio replies with an encrypted & Ed25519-signed token (`TFLIC2...` activation, `TFRST2...` password reset, `TFKEY2...` key rotation) using ephemeral X25519 ECDH + HKDF-SHA256 + AES-256-GCM and RFC 8785 JCS.
- **Encrypted Models, Images, Raw Files & Python Scripts (`v0.23`):**
  - **Chunked `AES-256-GCM` (`TFENC1`):** Encrypts assets in 4 MiB authenticated chunks with per-file HKDF keys and chunk sequence binding (blocks truncation, tampering, and chunk reordering).
  - **Key Delivery Sealed Inside `TFLIC2`:** Product asset decryption keys never live in the app folder; Vendor Studio seals them inside each device's encrypted `TFLIC2` token.
  - **Zero-Disk In-Memory Loading (`ShieldRuntime`):** Decrypts `.pt.tfenc`, `.safetensors.tfenc`, `.pkl.tfenc`, images, raw bytes, and Hugging Face / Ultralytics YOLO models strictly in RAM (`load_yolo_model`, `load_torch_model`, `load_hf_model`, `load_state_dict`, `load_pickle`, `decrypt_bytes`) and wipes temporary buffers after load.
- **Hardware Binding, Encrypted `.py` & Folder Lockdown (`v0.24`):**
  - **DPAPI + Hardware-Bound Device Identity:** `installationId` and `device-key.json` are bound to hardware signals and sealed via **Windows DPAPI (`win-dpapi-hw`)** or **HW AES-256-GCM (`hw-aes-gcm`)**, blocking disk/AppData cloning across PCs.
  - **Encrypted `.py.tfenc` Execution:** Encrypt Python app code and run strictly in memory (`run_encrypted_script`, `import_encrypted_module`, `python -m tfrenzy_shield run ...`) with automatic `.py.tfenc` import hook support.
  - **Production Folder Lockdown & Native Build Helpers:** `lock-folder` generates/applies Windows NTFS ACLs (`icacls`) and Linux `chmod 0700` + `systemd` configs; `build-native` compiles `tfrenzy_shield` into `.pyd`/`.so` extensions when Cython + C compiler are present.
- **Runtime Memory Guards & Zero-Secret Server Inference (`v0.25`):**
  - **RAM Page Pinning & Anti-Debug:** Best-effort `VirtualLock`/`mlock` keeps secret buffers off swap/pagefile; `ShieldRuntime.for_production(...)` blocks attached debuggers/tracers; `ephemeral_torch_model` / `ephemeral_yolo_model` flush RAM/VRAM right after inference.
  - **Zero-Secret Inference Server (`serve-yolo` + `RemoteInferenceClient`):** Keep `.pt.tfenc` weights strictly on your protected server and call inference over HTTP(S) from thin clients with zero local model weights.

---

## 1. Repository Layout

```text
tfrenzy-license-prototype/
├── Launch-Vendor-App.cmd           # Double-click Windows launcher for Vendor Studio
├── tfrenzy-shield-core/            # @tfrenzy/shield-core — Node.js verifier & TFENC1 asset SDK
│   ├── src/
│   │   ├── assets/asset-cipher.ts  # Chunked AES-256-GCM (TFENC1) encrypt/decrypt
│   │   ├── crypto/                 # canonicalize.ts, verification.ts, token-codec.ts
│   │   ├── device/                 # device-identity.ts, device-keys.ts
│   │   ├── state/                  # clock-state.ts, challenge-state.ts, password-state.ts
│   │   ├── license/                # license-schema.ts, license-validator.ts, license-errors.ts
│   │   └── sdk/shield-client.ts    # ShieldClient SDK (verify + decryptAssetFile)
│   └── tests/                      # 5 test files, 20 Vitest tests
│
├── issuer-cli/                     # @tfrenzy/shield-issuer — Vendor Studio & CLI (private keys only)
│   ├── src/
│   │   ├── key-generation.ts       # Ed25519 keygen, revocation & deletion + keyring.json
│   │   ├── token-issuer.ts         # TFLIC2 / TFRST2 / TFKEY2 issuer (embeds assetKeys)
│   │   ├── asset-keys.ts           # Per-product asset keys + folder/SDK packager
│   │   ├── desktop-app.ts          # Local Vendor Studio HTTP server + native folder/file picker
│   │   ├── desktop-ui.html         # Vendor Studio UI (Generate Token, Protect Assets, Keys, History)
│   │   └── cli.ts                  # `shield-issuer` CLI
│   └── tests/                      # 3 test files, 5 Vitest tests
│
├── protected-demo-app/             # Standalone Node.js demo app consuming @tfrenzy/shield-core
│   └── tests/                      # 1 test file, 1 Vitest test
│
├── tfrenzy_shield/                 # Python verifier, zero-disk AI runtime & lockdown SDK
│   ├── verifier.py                 # Ed25519 + X25519 + JCS + clock/nonce verification
│   ├── asset_cipher.py             # TFENC1 chunked AES-256-GCM + SafeTensors converter
│   ├── runtime.py                  # ShieldRuntime (PyTorch, YOLO, Hugging Face, pickle, .py.tfenc)
│   ├── hardware.py                 # Hardware fingerprint + Windows DPAPI / HW AES-GCM key sealing
│   ├── mem_guard.py                # VirtualLock/mlock pinning, buffer wipe & debugger detection
│   ├── folder_lock.py              # Windows icacls / Linux systemd lockdown & Cython helper
│   ├── inference_server.py         # SecureInferenceServer & RemoteInferenceClient
│   ├── ui_streamlit.py             # Drop-in Streamlit activation & recovery UI
│   ├── cli.py                      # `python -m tfrenzy_shield ...`
│   ├── requirements.txt            # cryptography>=41.0.0, rfc8785>=0.1.4
│   └── tests/                      # 4 test files, 14 cross-language/PyTorch/YOLO/security tests
│
└── README.md
```

---

## 2. Setup & Build All Packages From Scratch

Run from the repository root (`tfrenzy-license-prototype/`):

```powershell
npm --prefix tfrenzy-shield-core install
npm --prefix tfrenzy-shield-core run build
npm --prefix issuer-cli install
npm --prefix issuer-cli run build
npm --prefix protected-demo-app install
npm --prefix protected-demo-app run build
python -m pip install -r tfrenzy_shield/requirements.txt
```

---

## 3. Quick Start: Vendor Studio (`Launch-Vendor-App.cmd`)

Double-click **`Launch-Vendor-App.cmd`** (or run `npm --prefix issuer-cli run ui`) to open **TFrenzy Vendor Studio**:

1. **Create Signing Keys (`Keys & Revoke` tab):** Create an Ed25519 signing key (e.g. `tfrenzy-2026-11`). Public keys automatically sync to `tfrenzy_shield/keyring.json` and `tfrenzy-shield-core/keyring.json` (private keys never leave `issuer-cli/vendor-data/keys/`). You can also **Revoke** or **Delete** keys and **Clear/Delete** issued token history.
2. **Encrypt & Package a Project Folder (`Protect Assets` tab):**
   - Enter your `Product ID` (e.g. `tfrenzy-ocr`) and click **Create / Show Key**.
   - Click **Browse Folder...** (or **Browse In-App**) to select your client app folder.
   - Click **Encrypt & Prepare Selected Folder** — `.tfenc` files are written right inside that folder, and `tfrenzy_shield/` + synced `keyring.json` are copied in automatically.
3. **Activate Any Client Device (`Generate Token` tab):**
   - Client runs the app -> copies `TFREQ1...` -> you paste it into Vendor Studio -> click **Generate Encrypted Token** -> Vendor Studio automatically seals that product's `assetKeys` inside the encrypted `TFLIC2...` token.

---

## 4. Integrating Into Any Python / PyTorch / YOLO / Streamlit App

See [`tfrenzy_shield/README.md`](./tfrenzy_shield/README.md) for complete usage examples covering:
- `ShieldRuntime.for_streamlit(...)` and `ShieldRuntime.for_production(...)`
- `load_yolo_model`, `load_torch_model`, `load_hf_model`, `load_state_dict`, `load_pickle`, `decrypt_bytes`
- `ephemeral_yolo_model` / `ephemeral_torch_model`
- Running encrypted `.py.tfenc` scripts (`python -m tfrenzy_shield run ...`)
- Production folder lockdown (`python -m tfrenzy_shield lock-folder ...`)
- Server-side inference (`python -m tfrenzy_shield serve-yolo ...` + `RemoteInferenceClient`)

---

## 5. Running All Automated Tests

Run from the repository root (`tfrenzy-license-prototype/`):

```powershell
npm --prefix tfrenzy-shield-core test
npm --prefix issuer-cli test
npm --prefix protected-demo-app test
python -m unittest discover -s tfrenzy_shield/tests -p "test_*.py" -v
```

---

## 6. Security Model & Honest Offline Boundaries

1. **Encrypted `.tfenc` Assets & Hardware Key Sealing:** Unactivated folders on disk contain only AES-256-GCM ciphertext (`TFENC1`) and cannot be decrypted without a valid `TFLIC2` token bound to that device's hardware fingerprint + Windows DPAPI (`device-key.json`). Copying `AppData` + app folders between machines fails with `INSTALLATION_MISMATCH`.
2. **Clock-Rollback Guard:** `clock-state.json` detects backward system clock manipulation (`CLOCK_ROLLBACK_DETECTED`) and state corruption (`CLOCK_STATE_INVALID`). Note that an Administrator with unrestricted local filesystem access could delete state files unless protected by OS folder permissions.
3. **Offline Code & Runtime Limits:** Keeping plaintext `.py` entrypoints allows editing unless encrypted (`.py.tfenc`) or natively compiled (`.pyd`/`.so`), and **no pure offline client software on a standard OS can prevent a full local Administrator/`root` user from inspecting live RAM or GPU VRAM during inference**. Use **Zero-Secret Server Inference (`serve-yolo`)** when untrusted client hosts must never possess model weights.
4. **Offline Revocation:** Revoking a signing `keyId` takes effect on offline clients once they receive an updated `keyring.json` or apply a `TFKEY2...` key-update token.
