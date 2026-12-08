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

### Headless Python / FastAPI / Flask

```python
from tfrenzy_shield import ShieldRuntime

shield = ShieldRuntime(product_id="tfrenzy-ocr")
shield.require_active()  # raises ShieldVerificationError if unactivated/expired/tampered
state_dict = shield.load_state_dict("models/line_crnn_best.pt")
```

---

## 5. CLI Commands

```powershell
python -m tfrenzy_shield request-code --product tfrenzy-ocr --action activate
python -m tfrenzy_shield activate --token <TFLIC2_TOKEN> --product tfrenzy-ocr
python -m tfrenzy_shield verify --product tfrenzy-ocr
python -m tfrenzy_shield inspect-asset models/line_crnn_best.pt.tfenc
```

---

## 6. Run Cross-Language Tests (From Repo Root)

```powershell
python -m unittest discover -s tfrenzy_shield/tests -p "test_*.py" -v
```
