"""Local installation identity management (matching @tfrenzy/shield-core)."""

import os
import re
import sys
from pathlib import Path
from typing import Optional

from .hardware import derive_hardware_installation_id

_INSTALLATION_ID_RE = re.compile(r"^inst_[a-f0-9-]{16,64}$", re.IGNORECASE)


def _sanitize_segment(segment: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9._-]", "_", segment.strip())
    return cleaned if cleaned else "default-app"


def get_default_shield_data_dir(product_id: str = "default-app") -> Path:
    env_override = os.environ.get("TFRENZY_SHIELD_DATA_DIR", "").strip()
    app_segment = _sanitize_segment(product_id)

    if env_override:
        return Path(env_override).resolve() / app_segment

    home = Path.home()
    if sys.platform.startswith("win"):
        base = Path(os.environ.get("LOCALAPPDATA") or (home / "AppData" / "Local"))
        return base / "tfrenzy-shield" / app_segment
    if sys.platform == "darwin":
        return home / "Library" / "Application Support" / "tfrenzy-shield" / app_segment

    xdg = Path(os.environ.get("XDG_DATA_HOME") or (home / ".local" / "share"))
    return xdg / "tfrenzy-shield" / app_segment


def get_installation_id_path(
    product_id: str = "default-app",
    data_dir: Optional[str | Path] = None,
) -> Path:
    base = Path(data_dir).resolve() if data_dir else get_default_shield_data_dir(product_id)
    return base / "installation-id"


def get_or_create_installation_id(
    product_id: str = "default-app",
    data_dir: Optional[str | Path] = None,
) -> str:
    file_path = get_installation_id_path(product_id=product_id, data_dir=data_dir)
    if file_path.exists():
        existing = file_path.read_text(encoding="utf-8").strip()
        if _INSTALLATION_ID_RE.match(existing):
            return existing

    installation_id = derive_hardware_installation_id(product_id)
    file_path.parent.mkdir(parents=True, exist_ok=True)
    file_path.write_text(f"{installation_id}\n", encoding="utf-8")
    return installation_id
