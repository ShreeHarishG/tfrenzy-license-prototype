# `tfrenzy_shield` (Python Verifier v0.22)

Lightweight Python offline license verifier for **TFrenzy Shield** using **Ed25519** signatures (`cryptography`) and **RFC 8785 JSON Canonicalization Scheme** (`rfc8785`).

Contains **zero private-key or signing code** (~76 KB). Your public keys live inside `tfrenzy_shield/keyring.json`, so you only need to copy **one folder (`tfrenzy_shield/`)** into any Python project.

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
├── tfrenzy_shield/   # Includes bundled public keyring.json (auto-synced by Vendor Studio)
└── app.py            # Your Python / Streamlit application
```

On first run, `tfrenzy_shield` automatically seeds a writable copy of `keyring.json` inside `%LOCALAPPDATA%\tfrenzy-shield\<product_id>\keyring.json` so future `TFKEY2...` key rotations work even if the app directory is read-only.

---

## 3. Integrate Into Any Python App (2 Lines)

### Streamlit App (Built-in Client Activation & Password Recovery UI)

Place right after `st.set_page_config(...)`:

```python
import streamlit as st
from tfrenzy_shield import require_licensed_streamlit_ui

st.set_page_config(page_title="My App", layout="wide")

require_licensed_streamlit_ui(
    product_id="tfrenzy-cv-app",
    require_password=True,   # Optional local Admin Password + Hikvision-style Forgot Password reset
)
```

### Plain Python Script / FastAPI / Flask

```python
import sys
from tfrenzy_shield import verify_license_file

result = verify_license_file(expected_product_id="tfrenzy-cv-app")

if not result.valid:
    print(f"[BLOCKED] {result.code}: {result.message}", file=sys.stderr)
    sys.exit(1)

print(f"[ALLOWED] Licensed until {result.license['expiresAt']}")
```

---

## 4. CLI Commands (Optional)

```powershell
python -m tfrenzy_shield request-code --product tfrenzy-cv-app --action activate
python -m tfrenzy_shield activate --token <TFLIC2_TOKEN> --product tfrenzy-cv-app
python -m tfrenzy_shield verify --product tfrenzy-cv-app
```

---

## 5. Run Cross-Language Tests (From Repo Root)

```powershell
python -m unittest discover -s tfrenzy_shield/tests -p "test_*.py" -v
```
