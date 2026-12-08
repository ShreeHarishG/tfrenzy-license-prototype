"""Cross-platform hardware fingerprinting and OS-bound secret sealing (DPAPI / HW-AES-GCM)."""

from __future__ import annotations

import base64
import ctypes
import ctypes.wintypes
import hashlib
import os
import platform
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .errors import ShieldVerificationError

_CRYPTPROTECT_UI_FORBIDDEN = 0x01
_CRYPTPROTECT_LOCAL_MACHINE = 0x04


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(val: str) -> bytes:
    padded = val + "=" * ((4 - len(val) % 4) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _collect_windows_signals() -> List[str]:
    import winreg

    signals: List[str] = []
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography") as key:
            val, _ = winreg.QueryValueEx(key, "MachineGuid")
            if val:
                signals.append(f"mg:{val}")
    except OSError:
        pass

    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\BIOS") as key:
            for field in ("SystemManufacturer", "SystemProductName", "BaseBoardProduct"):
                try:
                    val, _ = winreg.QueryValueEx(key, field)
                    if val:
                        signals.append(f"{field}:{val}")
                except OSError:
                    pass
    except OSError:
        pass

    return signals


def _collect_linux_signals() -> List[str]:
    signals: List[str] = []
    for path_str in (
        "/etc/machine-id",
        "/var/lib/dbus/machine-id",
        "/sys/class/dmi/id/product_uuid",
        "/sys/class/dmi/id/board_serial",
    ):
        p = Path(path_str)
        try:
            if p.exists():
                txt = p.read_text(encoding="utf-8", errors="ignore").strip()
                if txt:
                    signals.append(f"{p.name}:{txt}")
        except OSError:
            pass
    return signals


def _collect_macos_signals() -> List[str]:
    signals: List[str] = []
    try:
        out = subprocess.check_output(
            ["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"],
            text=True,
            timeout=3,
        )
        for line in out.splitlines():
            if "IOPlatformUUID" in line:
                signals.append(line.strip())
                break
    except Exception:
        pass
    return signals


def get_hardware_fingerprint() -> str:
    """
    Returns a deterministic SHA-256 hardware fingerprint (`hw_<64-hex>`).
    Override `TFRENZY_SHIELD_HW_OVERRIDE` ONLY for automated unit tests simulating another machine.
    """
    override = os.environ.get("TFRENZY_SHIELD_HW_OVERRIDE", "").strip()
    if override:
        digest = hashlib.sha256(override.encode("utf-8")).hexdigest()
        return f"hw_{digest}"

    signals: List[str] = []
    if sys.platform.startswith("win"):
        signals.extend(_collect_windows_signals())
    elif sys.platform == "darwin":
        signals.extend(_collect_macos_signals())
    else:
        signals.extend(_collect_linux_signals())

    if not signals:
        signals.append(f"fallback:{platform.node()}:{uuid.getnode()}")

    payload = "|".join(signals).encode("utf-8")
    return f"hw_{hashlib.sha256(payload).hexdigest()}"


def derive_hardware_installation_id(product_id: str, hw_fingerprint: Optional[str] = None) -> str:
    """Derives a deterministic `inst_<uuid>` tied to this machine's hardware & productId."""
    fp = hw_fingerprint or get_hardware_fingerprint()
    digest = hashlib.sha256(f"tfrenzy-inst|{product_id}|{fp}".encode("utf-8")).digest()
    return f"inst_{uuid.UUID(bytes=digest[:16])}"


def _hw_hash(hw_fp: str) -> str:
    return hashlib.sha256(f"tfrenzy-hwhash|{hw_fp}".encode("utf-8")).hexdigest()


if sys.platform.startswith("win"):

    class _DATA_BLOB(ctypes.Structure):
        _fields_ = [
            ("cbData", ctypes.wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_byte)),
        ]

    _crypt32 = ctypes.windll.crypt32
    _kernel32 = ctypes.windll.kernel32
    _crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_wchar_p,
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.wintypes.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    _crypt32.CryptProtectData.restype = ctypes.wintypes.BOOL
    _crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.wintypes.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    _crypt32.CryptUnprotectData.restype = ctypes.wintypes.BOOL

    def _make_blob(raw: bytes) -> tuple[_DATA_BLOB, Any]:
        buf = (ctypes.c_byte * len(raw)).from_buffer_copy(raw)
        return _DATA_BLOB(len(raw), buf), buf

    def _dpapi_protect(secret: bytes, entropy: bytes) -> bytes:
        in_blob, _b1 = _make_blob(secret)
        ent_blob, _b2 = _make_blob(entropy)
        out_blob = _DATA_BLOB()
        flags = _CRYPTPROTECT_UI_FORBIDDEN
        if os.environ.get("TFRENZY_SHIELD_DPAPI_MACHINE", "").strip() == "1":
            flags |= _CRYPTPROTECT_LOCAL_MACHINE
        ok = _crypt32.CryptProtectData(
            ctypes.byref(in_blob),
            "TFrenzyShieldDeviceKey",
            ctypes.byref(ent_blob),
            None,
            None,
            flags,
            ctypes.byref(out_blob),
        )
        if not ok:
            raise ShieldVerificationError("DECRYPTION_FAILED", "Windows DPAPI failed to seal device key.")
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            _kernel32.LocalFree(out_blob.pbData)

    def _dpapi_unprotect(sealed: bytes, entropy: bytes) -> bytes:
        in_blob, _b1 = _make_blob(sealed)
        ent_blob, _b2 = _make_blob(entropy)
        out_blob = _DATA_BLOB()
        flags = _CRYPTPROTECT_UI_FORBIDDEN
        ok = _crypt32.CryptUnprotectData(
            ctypes.byref(in_blob),
            None,
            ctypes.byref(ent_blob),
            None,
            None,
            flags,
            ctypes.byref(out_blob),
        )
        if not ok:
            raise ShieldVerificationError(
                "DECRYPTION_FAILED",
                "Device key could not be unsealed on this machine/user (DPAPI or hardware mismatch).",
            )
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            _kernel32.LocalFree(out_blob.pbData)


def seal_secret_for_machine(
    secret: bytes,
    *,
    product_id: str,
    hw_fingerprint: Optional[str] = None,
) -> Dict[str, str]:
    """
    Seals a secret (e.g. X25519 device private key) to this exact hardware + OS account.
    """
    fp = hw_fingerprint or get_hardware_fingerprint()
    hw_digest = _hw_hash(fp)

    if sys.platform.startswith("win") and not os.environ.get("TFRENZY_SHIELD_HW_OVERRIDE"):
        entropy = f"tfrenzy-dpapi|{product_id}|{fp}".encode("utf-8")
        sealed = _dpapi_protect(secret, entropy)
        return {
            "scheme": "win-dpapi-hw",
            "hwHash": hw_digest,
            "sealed": _b64u_encode(sealed),
        }

    salt = os.urandom(16)
    iv = os.urandom(12)
    key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=f"tfrenzy-hw-seal|{product_id}".encode("utf-8"),
    ).derive(fp.encode("utf-8"))
    aad = f"hw-aes-gcm|{product_id}|{hw_digest}".encode("utf-8")
    ct = AESGCM(key).encrypt(iv, secret, aad)
    return {
        "scheme": "hw-aes-gcm",
        "hwHash": hw_digest,
        "salt": _b64u_encode(salt),
        "iv": _b64u_encode(iv),
        "sealed": _b64u_encode(ct),
    }


def unseal_secret_for_machine(
    record: Dict[str, Any],
    *,
    product_id: str,
    hw_fingerprint: Optional[str] = None,
) -> bytes:
    """
    Verifies machine hardware matches `hwHash` and unseals the protected secret.
    """
    fp = hw_fingerprint or get_hardware_fingerprint()
    current_hw = _hw_hash(fp)
    if record.get("hwHash") != current_hw:
        raise ShieldVerificationError(
            "INSTALLATION_MISMATCH",
            "Device key is bound to different hardware (machine clone detected).",
        )

    scheme = record.get("scheme")
    if scheme == "win-dpapi-hw":
        if not sys.platform.startswith("win"):
            raise ShieldVerificationError("DECRYPTION_FAILED", "DPAPI-sealed key requires Windows.")
        entropy = f"tfrenzy-dpapi|{product_id}|{fp}".encode("utf-8")
        return _dpapi_unprotect(_b64u_decode(str(record["sealed"])), entropy)

    if scheme == "hw-aes-gcm":
        salt = _b64u_decode(str(record["salt"]))
        iv = _b64u_decode(str(record["iv"]))
        ct = _b64u_decode(str(record["sealed"]))
        key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=f"tfrenzy-hw-seal|{product_id}".encode("utf-8"),
        ).derive(fp.encode("utf-8"))
        aad = f"hw-aes-gcm|{product_id}|{current_hw}".encode("utf-8")
        try:
            return AESGCM(key).decrypt(iv, ct, aad)
        except Exception as exc:
            raise ShieldVerificationError(
                "DECRYPTION_FAILED",
                "Could not decrypt hardware-bound device key.",
            ) from exc

    raise ShieldVerificationError("DECRYPTION_FAILED", f"Unsupported key sealing scheme: {scheme}")
