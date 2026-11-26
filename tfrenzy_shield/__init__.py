"""TFrenzy Shield v2.0 Python offline license verifier."""

from .clock_state import check_and_advance_clock_state, get_clock_state_path
from .device import get_installation_id_path, get_or_create_installation_id
from .errors import ShieldVerificationError
from .verifier import (
    SUPPORTED_SCHEMA_VERSION,
    VerificationResult,
    load_keyring,
    require_license_file,
    verify_license_file,
    verify_license_json,
)

__all__ = [
    "SUPPORTED_SCHEMA_VERSION",
    "ShieldVerificationError",
    "VerificationResult",
    "check_and_advance_clock_state",
    "get_clock_state_path",
    "get_installation_id_path",
    "get_or_create_installation_id",
    "load_keyring",
    "require_license_file",
    "verify_license_file",
    "verify_license_json",
]
