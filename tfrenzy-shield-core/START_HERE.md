# Beginner's Guide & Mentor Demo Script

If all the folders and TypeScript files feel overwhelming, start here! You can launch TFrenzy Shield Core as a **standalone desktop app window** (no browser URL bar or tabs) to demonstrate it to your mentor.

---

## 1. Launch the Desktop App Window

**Option A (Double-click on Windows):**
Double-click `Launch-Shield-App.cmd` inside `tfrenzy-shield-core/`.

**Option B (From Terminal):**
```bash
cd tfrenzy-shield-core
npm install
npm run build
npm run demo:ui
```

This opens a standalone **TFrenzy Shield** desktop window automatically (using Chrome/Edge App Mode with no address bar or tabs).

---

## 2. How to Explain It to Your Mentor (2-Minute Script)

Inside the app window, walk your mentor through these 4 points:

1. **Explain the Two Sides (Split View):**
   - *"The left window is **TFrenzy License Studio** (our vendor side). The right window is the **Protected Client App** on the customer's computer. They work offline without any cloud server."*
2. **Click `1. Valid Startup (Allowed)` in the left sidebar:**
   - *"TFrenzy creates a secret Private Key (stays with us) and ships only the Public Key inside the app. We sign a `license.json` file bound to Machine A. The client app verifies all 8 security checks and unlocks the Analytics module."*
3. **Click `2. Hacker Edits License`:**
   - *"If someone opens `license.json` and edits the expiry date to 2099 or unlocks extra features, Step 3 (`Ed25519 Signature`) catches the tampering and blocks the app."*
4. **Click `4. Copied to Machine B` and `6. Locked Feature (ai-export)`:**
   - *"Copying a valid license to another computer (Machine B) fails Step 7 (`MACHINE_MISMATCH`). Trying to open `ai-export` without entitlement fails Step 8 (`FEATURE_NOT_ENABLED`)."*

---

## 3. Plain-English Map of Folders

| Folder / File | What it is in plain English |
| :--- | :--- |
| `Launch-Shield-App.cmd` | **1-click Windows launcher** for the desktop demo app window. |
| `src/` | **The core Shield engine** (Ed25519 signing, verification, device ID, `ShieldClient` SDK, CLI). |
| `src/sdk/shield-client.ts` | **The 1 file your real Node.js app imports** (`new ShieldClient(...)` -> `verifyLicense()`). |
| `examples/visual-demo-ui/` | **The standalone desktop demo UI** (`npm run demo:ui`). |
| `examples/license-issuer/` | **Sample vendor script** generating test licenses in code. |
| `examples/protected-node-app/` | **Sample protected Node.js CLI app** showing startup & feature checks. |
| `tests/` | **Automated tests** (`npm test`) proving all security rules work. |
| `keys/` | Empty folder where you can save dev keys when testing CLI commands. |
| `dist/` | Auto-generated JavaScript output created by `npm run build`. |

---

## 4. Simple Glossary

- **Private Key (`private.pem`)**: TFrenzy's secret digital stamp. Used **only** to create licenses. Never put this inside a customer's app.
- **Public Key (`public.pem`)**: A verification key shipped inside the customer's app. It can **check** stamps, but cannot **create** them.
- **Installation ID (`inst_...`)**: A random ID stored on the customer's computer the first time the app runs, so a license can be locked to that installation.
- **`license.json`**: The signed file you send to the customer containing their product, expiry date, machine ID, and enabled features.
- **SDK (`ShieldClient`)**: The small helper class you import into your Node.js app to check `license.json` before your app starts.
