"""Thin Python verifier for TFrenzy Shield v2.0 licenses (Ed25519 + RFC 8785 JCS)."""

import base64
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Union

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .clock_state import (
    DEFAULT_CLOCK_ROLLBACK_TOLERANCE_SECONDS,
    check_and_advance_clock_state,
    parse_iso_utc,
    to_iso_utc,
)
from .device import get_or_create_installation_id
from .errors import ShieldVerificationError

SUPPORTED_SCHEMA_VERSION = "2.0"
_BASE64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_ALLOWED_PAYLOAD_KEYS = {
    "schemaVersion",
    "keyId",
    "productId",
    "installationId",
    "issuedAt",
    "expiresAt",
    "features",
}


@dataclass(frozen=True)
class VerificationResult:
    valid: bool
    code: str
    message: str
    checked_at: str
    license: Optional[Dict[str, Any]] = None
    details: Dict[str, Any] = field(default_factory=dict)


def _decode_base64url_strict(value: str) -> Optional[bytes]:
    if not value or not _BASE64URL_RE.match(value):
        return None
    padded = value + "=" * ((4 - len(value) % 4) % 4)
    try:
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception:
        return None
    reencoded = base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii")
    if reencoded != value:
        return None
    return decoded


def load_keyring(keyring_path: Union[str, Path]) -> Dict[str, Dict[str, str]]:
    """Loads a keyring.json file into an in-memory keyring mapping."""
    raw = json.loads(Path(keyring_path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("keys"), dict):
        raise ValueError("Invalid keyring.json format: expected top-level 'keys' object.")

    normalized: Dict[str, Dict[str, str]] = {}
    for key_id, entry in raw["keys"].items():
        if isinstance(entry, str):
            normalized[key_id] = {"publicKey": entry, "status": "active"}
        elif isinstance(entry, dict) and isinstance(entry.get("publicKey"), str):
            normalized[key_id] = {
                "publicKey": entry["publicKey"],
                "status": str(entry.get("status", "active")),
            }
        else:
            raise ValueError(f"Invalid keyring entry for keyId '{key_id}'.")
    return normalized


def _resolve_public_key(
    keyring: Optional[Mapping[str, Union[str, Mapping[str, Any]]]],
    key_id: Any,
) -> tuple[bool, Optional[Ed25519PublicKey], str, str]:
    if not keyring:
        return False, None, "MISSING_KEYRING", "Trusted public keyring is missing or empty."

    if not isinstance(key_id, str) or not key_id.strip():
        return False, None, "MISSING_KEY_ID", "License payload is missing a non-empty keyId."

    normalized_id = key_id.strip()
    if normalized_id not in keyring:
        return (
            False,
            None,
            "UNKNOWN_KEY_ID",
            f'Key ID "{normalized_id}" is not present in the trusted keyring.',
        )

    entry = keyring[normalized_id]
    if isinstance(entry, str):
        pem = entry
        status = "active"
    elif isinstance(entry, Mapping):
        pem = str(entry.get("publicKey", ""))
        status = str(entry.get("status", "active"))
    else:
        return False, None, "INVALID_PUBLIC_KEY", f'Invalid keyring entry for "{normalized_id}".'

    if status == "revoked":
        return False, None, "REVOKED_KEY_ID", f'Key ID "{normalized_id}" has been revoked.'

    if not pem.strip():
        return False, None, "INVALID_PUBLIC_KEY", f'Public key for "{normalized_id}" is empty.'

    try:
        key_obj = serialization.load_pem_public_key(pem.encode("utf-8"))
    except Exception as exc:
        return False, None, "INVALID_PUBLIC_KEY", f"Invalid public key PEM: {exc}"

    if not isinstance(key_obj, Ed25519PublicKey):
        return False, None, "INVALID_PUBLIC_KEY", "Expected an Ed25519 public key."

    return True, key_obj, "OK", ""


def verify_license_json(
    raw_license_json: str,
    *,
    keyring: Optional[Mapping[str, Union[str, Mapping[str, Any]]]],
    expected_product_id: str,
    expected_installation_id: str,
    required_features: Optional[Sequence[str]] = None,
    now: Optional[datetime] = None,
    clock_skew_seconds: float = 300.0,
    enforce_clock_rollback: bool = True,
    data_dir: Optional[Union[str, Path]] = None,
    clock_state_path: Optional[Union[str, Path]] = None,
    clock_rollback_tolerance_seconds: float = DEFAULT_CLOCK_ROLLBACK_TOLERANCE_SECONDS,
) -> VerificationResult:
    now_dt = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    checked_at = to_iso_utc(now_dt)

    def fail(code: str, message: str, details: Optional[Dict[str, Any]] = None) -> VerificationResult:
        return VerificationResult(
            valid=False,
            code=code,
            message=message,
            checked_at=checked_at,
            license=None,
            details=details or {},
        )

    # 1. Parse outer envelope
    try:
        envelope = json.loads(raw_license_json)
    except Exception:
        return fail("MALFORMED_LICENSE_ENVELOPE", "License file is not valid JSON.")

    if (
        not isinstance(envelope, dict)
        or set(envelope.keys()) != {"payload", "signature"}
        or not isinstance(envelope.get("payload"), dict)
        or not isinstance(envelope.get("signature"), str)
    ):
        return fail(
            "MALFORMED_LICENSE_ENVELOPE",
            "License envelope must contain a payload object and signature string.",
        )

    payload = envelope["payload"]
    signature_b64 = envelope["signature"]

    # 2. Keyring lookup by keyId
    ok_key, pub_key, key_err_code, key_err_msg = _resolve_public_key(
        keyring, payload.get("keyId")
    )
    if not ok_key or pub_key is None:
        return fail(key_err_code, key_err_msg, {"keyId": payload.get("keyId")})

    # 3. Decode detached signature strictly
    sig_bytes = _decode_base64url_strict(signature_b64)
    if sig_bytes is None or len(sig_bytes) != 64:
        return fail("INVALID_SIGNATURE", "License signature encoding or length is invalid.")

    # 4. Canonicalize payload via RFC 8785 (JCS) and verify Ed25519 signature FIRST
    try:
        jcs_bytes = rfc8785.dumps(payload)
    except Exception as exc:
        return fail("MALFORMED_PAYLOAD", f"Payload failed RFC 8785 canonicalization: {exc}")

    try:
        pub_key.verify(sig_bytes, jcs_bytes)
    except InvalidSignature:
        return fail(
            "INVALID_SIGNATURE",
            "License signature verification failed. The license may be forged or modified.",
        )

    # 5. Signature valid -> verify schemaVersion and payload structure
    schema_version = payload.get("schemaVersion")
    if not isinstance(schema_version, str):
        return fail("MALFORMED_PAYLOAD", "License payload is missing schemaVersion.")
    if schema_version != SUPPORTED_SCHEMA_VERSION:
        return fail(
            "UNSUPPORTED_SCHEMA_VERSION",
            f'Unsupported license schema version "{schema_version}". Expected "{SUPPORTED_SCHEMA_VERSION}".',
            {"supportedSchemaVersion": SUPPORTED_SCHEMA_VERSION, "actualSchemaVersion": schema_version},
        )

    if set(payload.keys()) != _ALLOWED_PAYLOAD_KEYS:
        return fail("MALFORMED_PAYLOAD", "License payload has missing or unexpected fields.")

    for str_field in ("keyId", "productId", "installationId", "issuedAt", "expiresAt"):
        val = payload.get(str_field)
        if not isinstance(val, str) or not val.strip():
            return fail("MALFORMED_PAYLOAD", f"Field '{str_field}' must be a non-empty string.")

    features = payload.get("features")
    if not isinstance(features, list) or not all(isinstance(f, str) and f.strip() for f in features):
        return fail("MALFORMED_PAYLOAD", "Field 'features' must be a list of non-empty strings.")

    try:
        issued_dt = parse_iso_utc(payload["issuedAt"])
        expires_dt = parse_iso_utc(payload["expiresAt"])
    except Exception:
        return fail("INVALID_TIMESTAMP", "License contains invalid issuedAt or expiresAt timestamps.")

    if expires_dt <= issued_dt:
        return fail("INVALID_TIMESTAMP", "expiresAt must be strictly later than issuedAt.")

    # 6. Monotonic clock-rollback check
    if enforce_clock_rollback:
        ok_clock, clock_code, clock_msg, clock_details = check_and_advance_clock_state(
            now_dt,
            product_id=expected_product_id,
            data_dir=data_dir,
            clock_state_path=clock_state_path,
            tolerance_seconds=clock_rollback_tolerance_seconds,
        )
        if not ok_clock and clock_code:
            return fail(clock_code, clock_msg, clock_details)

    # 7. Runtime expiration check
    if now_dt + timedelta(seconds=clock_skew_seconds) < issued_dt:
        return fail("LICENSE_NOT_YET_VALID", f'License is not valid until {payload["issuedAt"]}.')

    if now_dt >= expires_dt:
        return fail(
            "LICENSE_EXPIRED",
            f'License expired at {payload["expiresAt"]}.',
            {"expiresAt": payload["expiresAt"]},
        )

    # 8. Product & installation binding
    if payload["productId"] != expected_product_id:
        return fail(
            "PRODUCT_MISMATCH",
            f'License is issued for product "{payload["productId"]}", not "{expected_product_id}".',
        )

    if payload["installationId"] != expected_installation_id:
        return fail(
            "INSTALLATION_MISMATCH",
            "License is bound to a different installation ID.",
        )

    # 9. Feature entitlement check
    req = [f.strip() for f in (required_features or []) if f.strip()]
    enabled_set = set(features)
    missing = [f for f in req if f not in enabled_set]
    if missing:
        return fail(
            "FEATURE_NOT_ENABLED",
            f"License does not enable required feature(s): {', '.join(missing)}.",
            {"missingFeatures": missing, "enabledFeatures": features},
        )

    return VerificationResult(
        valid=True,
        code="VALID",
        message="License signature, keyId, clock state, and constraints verified successfully.",
        checked_at=checked_at,
        license=dict(payload),
    )


def verify_license_file(
    license_path: Union[str, Path],
    *,
    keyring: Optional[Mapping[str, Union[str, Mapping[str, Any]]]] = None,
    keyring_path: Optional[Union[str, Path]] = None,
    expected_product_id: str,
    expected_installation_id: Optional[str] = None,
    required_features: Optional[Sequence[str]] = None,
    now: Optional[datetime] = None,
    enforce_clock_rollback: bool = True,
    data_dir: Optional[Union[str, Path]] = None,
    clock_state_path: Optional[Union[str, Path]] = None,
    clock_rollback_tolerance_seconds: float = DEFAULT_CLOCK_ROLLBACK_TOLERANCE_SECONDS,
) -> VerificationResult:
    now_dt = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    checked_at = to_iso_utc(now_dt)

    resolved_keyring = keyring
    if resolved_keyring is None and keyring_path is not None:
        try:
            resolved_keyring = load_keyring(keyring_path)
        except Exception as exc:
            return VerificationResult(
                valid=False,
                code="MISSING_KEYRING",
                message=f"Could not load keyring file: {exc}",
                checked_at=checked_at,
            )

    lic_path = Path(license_path)
    if not lic_path.exists():
        return VerificationResult(
            valid=False,
            code="LICENSE_FILE_NOT_FOUND",
            message=f"License file not found at {lic_path.resolve()}.",
            checked_at=checked_at,
        )

    try:
        raw_text = lic_path.read_text(encoding="utf-8")
    except Exception as exc:
        return VerificationResult(
            valid=False,
            code="LICENSE_FILE_READ_ERROR",
            message=f"Failed to read license file: {exc}",
            checked_at=checked_at,
        )

    inst_id = expected_installation_id or get_or_create_installation_id(
        product_id=expected_product_id,
        data_dir=data_dir,
    )

    return verify_license_json(
        raw_text,
        keyring=resolved_keyring,
        expected_product_id=expected_product_id,
        expected_installation_id=inst_id,
        required_features=required_features,
        now=now_dt,
        enforce_clock_rollback=enforce_clock_rollback,
        data_dir=data_dir,
        clock_state_path=clock_state_path,
        clock_rollback_tolerance_seconds=clock_rollback_tolerance_seconds,
    )


def require_license_file(
    license_path: Union[str, Path],
    **kwargs: Any,
) -> Dict[str, Any]:
    result = verify_license_file(license_path, **kwargs)
    if not result.valid or result.license is None:
        raise ShieldVerificationError(result.code, result.message, result.details)
    return result.license
