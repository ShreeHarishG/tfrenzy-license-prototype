# `tfrenzy_shield` (Python Verifier & Zero-Disk Asset Runtime v0.23)

Lightweight Python offline license verifier and encrypted model/asset loader for **TFrenzy Shield** using **Ed25519**, **X25519 + HKDF-SHA256**, **RFC 8785 JCS**, and chunked **AES-256-GCM (`TFENC1`)**.

Contains **zero private-key or signing code**. Public keys live in `tfrenzy_shield/keyring.json`, and encrypted `.tfenc` models/images can only be unlocked in RAM after the device is activated with a `TFLIC2` token from Vendor Studio.

---

## 1. Install Dependencies

Inside your Python project (or virtual environment):

```powershell
python -m pip install -r tfrenzy_shield/requirements.txt
```

If using a `venv`:

```powershell
.\venv\Scripts\python.exe -m pip install -r tfrenzy_shield/requirements.txt
```

---

## 2. Copy Only One Folder Into Your Python Project

```text
your-python-project/
├── tfrenzy_shield/                 # Includes bundled public keyring.json
├── models/line_crnn_best.pt.tfenc  # Encrypted weights (zero plaintext .pt on disk)
├── assets/logo.png.tfenc           # Encrypted images / raw files
└── app.py                          # Your Python / Streamlit application
```

On first run, `tfrenzy_shield` automatically seeds a writable copy of `keyring.json` inside `%LOCALAPPDATA%\tfrenzy-shield\<product_id>\keyring.json` so future `TFKEY2...` key rotations work even if the app folder is read-only.

---

## 3. Encrypt `.pt`, `.safetensors`, Images & Raw Files (One-Time Packaging)

Option A — In **Vendor Studio** (`Protect Assets` tab):
1. Enter your Product ID (e.g. `tfrenzy-ocr`) and click **Create / Show Key**.
2. Enter your model/assets folder or file and click **Encrypt Assets to .tfenc**.
3. Remove the unencrypted `.pt` / `.png` / `.pkl` files before shipping to client devices.

Option B — On your Python/GPU build machine (also converts `.pt` -> `.safetensors.tfenc`):

```powershell
python -m tfrenzy_shield encrypt-asset `
  --in models/line_crnn_best.pt `
  --product tfrenzy-ocr `
  --key-id ak-1 `
  --asset-key <KEY_FROM_VENDOR_STUDIO> `
  --convert-safetensors `
  --delete-source
```

Whenever you issue a `TFLIC2` token in Vendor Studio for `tfrenzy-ocr`, the product's asset key is automatically sealed inside that device's encrypted `TFLIC2` token.

---

## 4. Integrate Into Any Python / Streamlit App (Zero-Disk RAM Loading)

### Streamlit + PyTorch / OCR App

```python
import streamlit as st
from tfrenzy_shield import ShieldRuntime

st.set_page_config(page_title="My AI App", layout="wide")

# 1. Verifies license (or shows Hikvision-style Activation UI if not activated)
shield = ShieldRuntime.for_streamlit(
    product_id="tfrenzy-ocr",
    require_password=False,
)

# 2. Load encrypted .pt or .safetensors directly in memory (never touches disk, buffer wiped!)
@st.cache_resource
def load_ocr_line_model():
    return shield.load_torch_model(
        "models/line_crnn_best.pt",   # auto-finds .pt.tfenc or .safetensors.tfenc
        model_factory=build_line_model,
        map_location="cuda",
    )

# 3. Load encrypted Florence-2 / Hugging Face folder weights cleanly in RAM
@st.cache_resource
def load_florence_model():
    return shield.load_hf_model(
        "models/checkpoints/florence2-finetuned-best",
        device="cuda",
        trust_remote_code=True,
    )

# 4. Load Ultralytics YOLO .pt.tfenc directly in RAM (no disk writes):
yolo_model = shield.load_yolo_model("models/last.pt.tfenc")

# 5. Load encrypted legacy pickle / images / raw files in memory
char_lm = shield.load_pickle("models/lm/char_lm.pkl.tfenc")
st.image(shield.decrypt_bytes("assets/banner.png.tfenc"))
```

### Normal Python App (OpenCV / YOLO / Desktop / Script) — Zero-CLI Activation UI

```python
from tfrenzy_shield import ShieldRuntime

# Opens a lightweight Client Activation & Password window ONLY if unactivated (or password required);
# once activated, closes the temporary window cleanly and launches your app immediately!
shield = ShieldRuntime.for_app(product_id="tfrenzy-ocr", require_password=False)
model = shield.load_yolo_model("models/last.pt.tfenc")
```

### Headless Server / FastAPI / Worker (No UI)

```python
from tfrenzy_shield import ShieldRuntime

shield = ShieldRuntime(product_id="tfrenzy-ocr")
shield.require_active()  # raises ShieldVerificationError if unactivated/expired/tampered
state_dict = shield.load_state_dict("models/line_crnn_best.pt")
```

---

## 5. CLI Commands

```powershell
python -m tfrenzy_shield ui --product tfrenzy-ocr                    # open Client Activation & Password UI window
python -m tfrenzy_shield run --ui --product tfrenzy-ocr app.py.tfenc  # auto-activate via UI then run encrypted script
python -m tfrenzy_shield request-code --product tfrenzy-ocr --action activate
python -m tfrenzy_shield activate --token <TFLIC2_TOKEN> --product tfrenzy-ocr
python -m tfrenzy_shield verify --product tfrenzy-ocr
python -m tfrenzy_shield inspect-asset models/line_crnn_best.pt.tfenc
python -m tfrenzy_shield run --product tfrenzy-ocr app_main.py.tfenc -- --source 0 --show
python -m tfrenzy_shield lock-folder --path C:\prod\my-ocr-app   # generates NTFS ACL lockdown script
python -m tfrenzy_shield check-native                            # checks Cython/MSVC compiler readiness
python -m tfrenzy_shield serve-yolo --product tfrenzy-ocr --weights models/last.pt.tfenc --port 8765
```

---

## 6. Hardening & Zero-Secret Server Modes (v0.24 – v0.25)
- **Hardware-Bound Identity & Key Sealing:** `installationId` and `device-key.json` are bound to machine hardware signals (`win-dpapi-hw` DPAPI on Windows, `hw-aes-gcm` on Linux/macOS) so copying license state to another PC is rejected (`INSTALLATION_MISMATCH`).
- **Encrypted App Modules (`.py.tfenc`):** Encrypt core Python logic too and execute strictly in memory with `shield.import_encrypted_module(...)` / `shield.run_encrypted_script(...)` or `python -m tfrenzy_shield run ...`.
- **Production Folder Lockdown:** `python -m tfrenzy_shield lock-folder --path <dir> [--apply]` generates or applies NTFS ACLs (Windows `icacls` / Linux `systemd` + `chmod 0700`) so standard local users cannot enter or read the production folder.
- **Native Compilation (`build-native`):** Once Cython + MSVC/GCC are installed, run `python -m tfrenzy_shield build-native --out dist` to compile `tfrenzy_shield` (and extra entry modules) into native `.pyd`/`.so` extensions.
- **Runtime Memory Pinning, Anti-Debug & Ephemeral Inference:** Use `ShieldRuntime.for_production(...)` + `with shield.ephemeral_yolo_model(...)` to pin key buffers off swap (`VirtualLock`/`mlock`), reject attached debuggers, and flush RAM/CUDA VRAM immediately after inference.
- **Zero-Secret Client / Server-Side Inference:** Host `.pt.tfenc` weights on your own protected GPU server via `python -m tfrenzy_shield serve-yolo ...` and call it from thin clients using `RemoteInferenceClient` — no `.pt` weights or `.tfenc` files ever leave your server.

---

## 7. Run Cross-Language Tests (From Repo Root)

```powershell
python -m unittest discover -s tfrenzy_shield/tests -p "test_*.py" -v
```
