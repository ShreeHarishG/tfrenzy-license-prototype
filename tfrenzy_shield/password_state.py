"""Salted scrypt local admin password store (compatible with @tfrenzy/shield-core)."""

import hashlib
import hmac
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Union

from .clock_state import to_iso_utc
from .device import get_default_shield_data_dir


def get_password_state_path(
    product_id: str = "default-app",
    data_dir: Optional[Union[str, Path]] = None,
) -> Path:
    base = Path(data_dir).resolve() if data_dir else get_default_shield_data_dir(product_id)
    return base / "password-state.json"


def _read_password_record(file_path: Path) -> Optional[dict]:
    if not file_path.exists():
        return None
    try:
        raw = json.loads(file_path.read_text(encoding="utf-8"))
        if (
            isinstance(raw, dict)
            and raw.get("algorithm") == "scrypt"
            and isinstance(raw.get("salt"), str)
            and isinstance(raw.get("hash"), str)
        ):
            return raw
    except Exception:
        pass
    return None


def has_admin_password(
    product_id: str = "default-app",
    data_dir: Optional[Union[str, Path]] = None,
) -> bool:
    return _read_password_record(get_password_state_path(product_id, data_dir)) is not None


def set_admin_password(
    new_password: str,
    product_id: str = "default-app",
    data_dir: Optional[Union[str, Path]] = None,
) -> None:
    if len(new_password) < 4:
        raise ValueError("Password must be at least 4 characters.")
    file_path = get_password_state_path(product_id, data_dir)
    salt = os.urandom(16).hex()
    derived = hashlib.scrypt(
        new_password.encode("utf-8"),
        salt=salt.encode("utf-8"),
        n=16384,
        r=8,
        p=1,
        dklen=32,
    )
    record = {
        "algorithm": "scrypt",
        "salt": salt,
        "hash": derived.hex(),
        "updatedAt": to_iso_utc(datetime.now(timezone.utc)),
    }
    file_path.parent.mkdir(parents=True, exist_ok=True)
    file_path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")


def verify_admin_password(
    candidate: str,
    product_id: str = "default-app",
    data_dir: Optional[Union[str, Path]] = None,
) -> bool:
    rec = _read_password_record(get_password_state_path(product_id, data_dir))
    if not rec:
        return False
    derived = hashlib.scrypt(
        candidate.encode("utf-8"),
        salt=rec["salt"].encode("utf-8"),
        n=16384,
        r=8,
        p=1,
        dklen=32,
    )
    stored = bytes.fromhex(rec["hash"])
    return hmac.compare_digest(derived, stored)
