"""Persistent X25519 device key pair for encrypted v0.22 token exchange."""

import base64
import json
from pathlib import Path
from typing import Optional, Tuple, Union

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)

from .device import get_default_shield_data_dir
from .errors import ShieldVerificationError
from .hardware import (
    get_hardware_fingerprint,
    seal_secret_for_machine,
    unseal_secret_for_machine,
)


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode_32(val: str) -> bytes:
    padded = val + "=" * ((4 - len(val) % 4) % 4)
    raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    if len(raw) != 32:
        raise ValueError("Expected 32-byte X25519 key.")
    return raw


def get_device_key_path(
    product_id: str = "default-app",
    data_dir: Optional[Union[str, Path]] = None,
) -> Path:
    base = Path(data_dir).resolve() if data_dir else get_default_shield_data_dir(product_id)
    return base / "device-key.json"


def get_or_create_device_keypair(
    product_id: str = "default-app",
    data_dir: Optional[Union[str, Path]] = None,
    *,
    allow_recreate_on_hw_mismatch: bool = False,
) -> Tuple[str, str]:
    """
    Returns `(publicKeyB64, privateKeyB64)` as raw 32-byte base64url strings.
    Private keys are stored hardware-sealed via Windows DPAPI or HKDF+AES-256-GCM.
    """
    key_path = get_device_key_path(product_id=product_id, data_dir=data_dir)
    if key_path.exists():
        try:
            raw = json.loads(key_path.read_text(encoding="utf-8"))
        except Exception:
            raw = {}

        if isinstance(raw, dict):
            pub_b64 = raw.get("publicKeyB64")
            scheme = raw.get("scheme")
            if isinstance(pub_b64, str) and isinstance(scheme, str):
                try:
                    priv_bytes = unseal_secret_for_machine(raw, product_id=product_id)
                    priv_b64 = priv_bytes.decode("ascii")
                    X25519PublicKey.from_public_bytes(_b64u_decode_32(pub_b64))
                    X25519PrivateKey.from_private_bytes(_b64u_decode_32(priv_b64))
                    return pub_b64, priv_b64
                except ShieldVerificationError:
                    if not allow_recreate_on_hw_mismatch:
                        raise

            # Transparently upgrade legacy unsealed device-key.json on first read
            priv_b64_legacy = raw.get("privateKeyB64")
            if isinstance(pub_b64, str) and isinstance(priv_b64_legacy, str):
                try:
                    X25519PublicKey.from_public_bytes(_b64u_decode_32(pub_b64))
                    X25519PrivateKey.from_private_bytes(_b64u_decode_32(priv_b64_legacy))
                    _write_sealed_device_key(
                        key_path,
                        product_id=product_id,
                        pub_b64=pub_b64,
                        priv_b64=priv_b64_legacy,
                    )
                    return pub_b64, priv_b64_legacy
                except Exception:
                    pass

    priv = X25519PrivateKey.generate()
    pub = priv.public_key()
    pub_b64 = _b64u_encode(pub.public_bytes_raw())
    priv_b64 = _b64u_encode(priv.private_bytes_raw())

    _write_sealed_device_key(
        key_path,
        product_id=product_id,
        pub_b64=pub_b64,
        priv_b64=priv_b64,
    )
    return pub_b64, priv_b64


def _write_sealed_device_key(
    key_path: Path,
    *,
    product_id: str,
    pub_b64: str,
    priv_b64: str,
) -> None:
    sealed_meta = seal_secret_for_machine(
        priv_b64.encode("ascii"),
        product_id=product_id,
        hw_fingerprint=get_hardware_fingerprint(),
    )
    doc = {
        "v": 2,
        "publicKeyB64": pub_b64,
        **sealed_meta,
    }
    key_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
