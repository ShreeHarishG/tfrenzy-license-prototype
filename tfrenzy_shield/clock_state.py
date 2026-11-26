"""Monotonic clock-rollback detection state (compatible with @tfrenzy/shield-core)."""

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from .device import get_default_shield_data_dir

DEFAULT_CLOCK_ROLLBACK_TOLERANCE_SECONDS = 5.0


def parse_iso_utc(value: str) -> datetime:
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        raise ValueError("Timestamp must include a timezone.")
    return dt.astimezone(timezone.utc)


def to_iso_utc(dt: datetime) -> str:
    utc_dt = dt.astimezone(timezone.utc)
    return utc_dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def get_clock_state_path(
    product_id: str = "default-app",
    data_dir: Optional[str | Path] = None,
    clock_state_path: Optional[str | Path] = None,
) -> Path:
    if clock_state_path:
        return Path(clock_state_path).resolve()
    base = Path(data_dir).resolve() if data_dir else get_default_shield_data_dir(product_id)
    return base / "clock-state.json"


def check_and_advance_clock_state(
    now: datetime,
    product_id: str = "default-app",
    data_dir: Optional[str | Path] = None,
    clock_state_path: Optional[str | Path] = None,
    tolerance_seconds: float = DEFAULT_CLOCK_ROLLBACK_TOLERANCE_SECONDS,
) -> Tuple[bool, Optional[str], str, Dict[str, Any]]:
    path = get_clock_state_path(
        product_id=product_id,
        data_dir=data_dir,
        clock_state_path=clock_state_path,
    )
    now_utc = now.astimezone(timezone.utc)
    now_iso = to_iso_utc(now_utc)

    last_seen_dt: Optional[datetime] = None
    if path.exists():
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict) or not isinstance(raw.get("lastSeenAt"), str):
                return (
                    False,
                    "CLOCK_STATE_INVALID",
                    "Clock state file is malformed.",
                    {"clockStatePath": str(path)},
                )
            last_seen_dt = parse_iso_utc(raw["lastSeenAt"])
        except Exception:
            return (
                False,
                "CLOCK_STATE_INVALID",
                "Clock state file does not contain valid JSON or timestamp.",
                {"clockStatePath": str(path)},
            )

    if last_seen_dt is not None:
        delta_seconds = (last_seen_dt - now_utc).total_seconds()
        if delta_seconds > tolerance_seconds:
            return (
                False,
                "CLOCK_ROLLBACK_DETECTED",
                f"System clock ({now_iso}) is earlier than last seen timestamp ({to_iso_utc(last_seen_dt)}).",
                {
                    "currentTime": now_iso,
                    "lastSeenAt": to_iso_utc(last_seen_dt),
                    "toleranceSeconds": tolerance_seconds,
                },
            )
        if now_utc <= last_seen_dt:
            return True, None, "OK", {"lastSeenAt": to_iso_utc(last_seen_dt)}

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps({"lastSeenAt": now_iso}, indent=2) + "\n",
        encoding="utf-8",
    )
    return True, None, "OK", {"lastSeenAt": now_iso}
