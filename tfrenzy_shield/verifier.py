"""Thin Python verifier for TFrenzy Shield v2.0 & v0.22 licenses/tokens."""

import base64
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Mapping, Optional, Sequence, Tuple, Union

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .challenge_state import consume_pending_challenge, issue_pending_challenge
from .clock_state import (
    DEFAULT_CLOCK_ROLLBACK_TOLERANCE_SECONDS,
    check_and_advance_clock_state,
    parse_iso_utc,
    to_iso_utc,
)
from .device import get_default_shield_data_dir, get_or_create_installation_id
from .device_keys import get_or_create_device_keypair
from .errors import ShieldVerificationError
from .password_state import set_admin_password
from .token_codec import (
    TOKEN_VERSION,
    encode_request_code,
    is_compact_response_token,
    verify_and_decrypt_response_token,
)

SUPPORTED_SCHEMA_VERSION = "2.0"
_BASE64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_ALLOWED_PAYLOAD_KEYS = {
    "schemaVersion",
    "keyId",
    "productId",
    "installationId",
    "issuedAt",
    "expiresAt",
}


@dataclass(frozen=True)
class VerificationResult:
    valid: bool
    code: str
    message: str
    checked_at: str
    license: Optional[Dict[str, Any]] = None
    details: Dict[str, Any] = field(default_factory=dict)
    asset_keys: Optional[Dict[str, str]] = None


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


def get_license_token_path(
    product_id: str = "default-app",
    data_dir: Optional[Union[str, Path]] = None,
) -> Path:
    base = Path(data_dir).resolve() if data_dir else get_default_shield_data_dir(product_id)
    return base / "license.token"


def get_bundled_keyring_path() -> Path:
    return Path(__file__).resolve().parent / "keyring.json"


def get_local_keyring_path(
    product_id: str = "default-app",
    data_dir: Optional[Union[str, Path]] = None,
) -> Path:
    base = Path(data_dir).resolve() if data_dir else get_default_shield_data_dir(product_id)
    return base / "keyring.json"


def _resolve_or_seed_keyring(
    *,
    keyring: Optional[Mapping[str, Union[str, Mapping[str, Any]]]],
    keyring_path: Optional[Union[str, Path]],
    product_id: str,
    data_dir: Optional[Union[str, Path]],
) -> Tuple[Optional[Mapping[str, Union[str, Mapping[str, Any]]]], Path]:
    local_path = get_local_keyring_path(product_id=product_id, data_dir=data_dir)
    if keyring is not None:
        return keyring, (Path(keyring_path).resolve() if keyring_path else local_path)

    if keyring_path is not None:
        kr_path = Path(keyring_path).resolve()
        return load_keyring(kr_path), kr_path

    if local_path.exists():
        loaded = load_keyring(local_path)
        if loaded:
            return loaded, local_path

    bundled = get_bundled_keyring_path()
    if bundled.exists():
        loaded_bundled = load_keyring(bundled)
        if loaded_bundled:
            local_path.parent.mkdir(parents=True, exist_ok=True)
            local_path.write_text(bundled.read_text(encoding="utf-8"), encoding="utf-8")
            return loaded_bundled, local_path

    raise ValueError(
        "No trusted keyring found. Sync keys from Vendor Studio or pass keyring_path."
    )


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


def _validate_common_business_rules(
    payload: Dict[str, Any],
    *,
    expected_product_id: str,
    expected_installation_id: str,
    now_dt: datetime,
    checked_at: str,
    clock_skew_seconds: float,
    enforce_clock_rollback: bool,
    data_dir: Optional[Union[str, Path]],
    clock_state_path: Optional[Union[str, Path]],
    clock_rollback_tolerance_seconds: float,
) -> VerificationResult:
    def fail(code: str, message: str, details: Optional[Dict[str, Any]] = None) -> VerificationResult:
        return VerificationResult(
            valid=False,
            code=code,
            message=message,
            checked_at=checked_at,
            license=None,
            details=details or {},
        )

    try:
        issued_dt = parse_iso_utc(payload["issuedAt"])
        expires_dt = parse_iso_utc(payload["expiresAt"])
    except Exception:
        return fail("INVALID_TIMESTAMP", "License contains invalid issuedAt or expiresAt timestamps.")

    if expires_dt <= issued_dt:
        return fail("INVALID_TIMESTAMP", "expiresAt must be strictly later than issuedAt.")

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

    if now_dt + timedelta(seconds=clock_skew_seconds) < issued_dt:
        return fail("LICENSE_NOT_YET_VALID", f'License is not valid until {payload["issuedAt"]}.')

    if now_dt >= expires_dt:
        return fail(
            "LICENSE_EXPIRED",
            f'License expired at {payload["expiresAt"]}.',
            {"expiresAt": payload["expiresAt"]},
        )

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

    return VerificationResult(
        valid=True,
        code="VALID",
        message="License signature, keyId, clock state, and constraints verified successfully.",
        checked_at=checked_at,
        license=dict(payload),
    )


def create_request_code(
    *,
    action: str = "activate",
    product_id: str,
    data_dir: Optional[Union[str, Path]] = None,
    now: Optional[datetime] = None,
) -> str:
    """Generates a Hikvision-style copyable TFREQ1... request code for Vendor Studio."""
    if action not in ("activate", "reset-password", "rotate-key"):
        raise ValueError(f"Unsupported request action: {action}")
    inst_id = get_or_create_installation_id(product_id=product_id, data_dir=data_dir)
    pub_b64, _ = get_or_create_device_keypair(
        product_id=product_id,
        data_dir=data_dir,
        allow_recreate_on_hw_mismatch=True,
    )
    challenge = issue_pending_challenge(
        action, product_id=product_id, data_dir=data_dir, now=now
    )
    return encode_request_code(
        action=action,
        product_id=product_id,
        installation_id=inst_id,
        device_public_key_b64=pub_b64,
        challenge_nonce=challenge["nonce"],
        created_at=challenge["createdAt"],
    )


def verify_activation_token(
    token_string: str,
    *,
    keyring: Optional[Mapping[str, Union[str, Mapping[str, Any]]]],
    expected_product_id: str,
    expected_installation_id: str,
    device_private_key_b64: Optional[str],
    now: Optional[datetime] = None,
    clock_skew_seconds: float = 300.0,
    enforce_clock_rollback: bool = True,
    data_dir: Optional[Union[str, Path]] = None,
    clock_state_path: Optional[Union[str, Path]] = None,
    clock_rollback_tolerance_seconds: float = DEFAULT_CLOCK_ROLLBACK_TOLERANCE_SECONDS,
) -> VerificationResult:
    now_dt = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    checked_at = to_iso_utc(now_dt)

    if not device_private_key_b64:
        return VerificationResult(
            valid=False,
            code="DECRYPTION_FAILED",
            message="Device private key is required to decrypt compact TFLIC2 tokens.",
            checked_at=checked_at,
        )

    ok, err_code, err_msg, _, payload = verify_and_decrypt_response_token(
        token_string,
        keyring=keyring,
        expected_installation_id=expected_installation_id,
        device_private_key_b64=device_private_key_b64,
        expected_type="TFLIC2",
    )
    if not ok or payload is None:
        return VerificationResult(
            valid=False,
            code=err_code,
            message=err_msg,
            checked_at=checked_at,
        )

    schema_ver = payload.get("schemaVersion")
    if schema_ver != TOKEN_VERSION:
        return VerificationResult(
            valid=False,
            code="UNSUPPORTED_SCHEMA_VERSION",
            message=f'Unsupported token schema version "{schema_ver}". Expected "{TOKEN_VERSION}".',
            checked_at=checked_at,
        )

    for field_name in ("keyId", "productId", "installationId", "issuedAt", "expiresAt"):
        val = payload.get(field_name)
        if not isinstance(val, str) or not val.strip():
            return VerificationResult(
                valid=False,
                code="MALFORMED_PAYLOAD",
                message=f"Field '{field_name}' must be a non-empty string.",
                checked_at=checked_at,
            )

    asset_keys: Optional[Dict[str, str]] = None
    raw_asset_keys = payload.get("assetKeys")
    if raw_asset_keys is not None:
        if not isinstance(raw_asset_keys, dict):
            return VerificationResult(
                valid=False,
                code="MALFORMED_PAYLOAD",
                message="Field 'assetKeys' must be an object mapping keyId -> base64url key.",
                checked_at=checked_at,
            )
        parsed_asset_keys: Dict[str, str] = {}
        for ak_id, ak_val in raw_asset_keys.items():
            if not isinstance(ak_id, str) or not ak_id.strip() or not isinstance(ak_val, str):
                return VerificationResult(
                    valid=False,
                    code="MALFORMED_PAYLOAD",
                    message="Each assetKeys entry must map non-empty string keyId to base64url key.",
                    checked_at=checked_at,
                )
            ak_raw = _decode_base64url_strict(ak_val.strip())
            if ak_raw is None or len(ak_raw) != 32:
                return VerificationResult(
                    valid=False,
                    code="MALFORMED_PAYLOAD",
                    message=f"Asset key '{ak_id}' must decode to 32 bytes.",
                    checked_at=checked_at,
                )
            parsed_asset_keys[ak_id.strip()] = ak_val.strip()
        if parsed_asset_keys:
            asset_keys = parsed_asset_keys

    normalized = {
        "schemaVersion": SUPPORTED_SCHEMA_VERSION,
        "keyId": payload["keyId"],
        "productId": payload["productId"],
        "installationId": payload["installationId"],
        "issuedAt": payload["issuedAt"],
        "expiresAt": payload["expiresAt"],
    }
    res = _validate_common_business_rules(
        normalized,
        expected_product_id=expected_product_id,
        expected_installation_id=expected_installation_id,
        now_dt=now_dt,
        checked_at=checked_at,
        clock_skew_seconds=clock_skew_seconds,
        enforce_clock_rollback=enforce_clock_rollback,
        data_dir=data_dir,
        clock_state_path=clock_state_path,
        clock_rollback_tolerance_seconds=clock_rollback_tolerance_seconds,
    )
    if res.valid and asset_keys:
        return VerificationResult(
            valid=res.valid,
            code=res.code,
            message=res.message,
            checked_at=res.checked_at,
            license=res.license,
            details=res.details,
            asset_keys=asset_keys,
        )
    return res


def activate_with_token(
    token_string: str,
    *,
    keyring_path: Optional[Union[str, Path]] = None,
    keyring: Optional[Mapping[str, Union[str, Mapping[str, Any]]]] = None,
    expected_product_id: str,
    data_dir: Optional[Union[str, Path]] = None,
    now: Optional[datetime] = None,
    save: bool = True,
) -> VerificationResult:
    try:
        resolved_keyring, _ = _resolve_or_seed_keyring(
            keyring=keyring,
            keyring_path=keyring_path,
            product_id=expected_product_id,
            data_dir=data_dir,
        )
    except Exception as exc:
        now_dt = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        return VerificationResult(
            valid=False,
            code="MISSING_KEYRING",
            message=str(exc),
            checked_at=to_iso_utc(now_dt),
        )

    inst_id = get_or_create_installation_id(product_id=expected_product_id, data_dir=data_dir)
    try:
        _, dev_priv = get_or_create_device_keypair(product_id=expected_product_id, data_dir=data_dir)
    except ShieldVerificationError as exc:
        return VerificationResult(
            valid=False,
            code=exc.code,
            message=exc.message,
            checked_at=to_iso_utc((now or datetime.now(timezone.utc)).astimezone(timezone.utc)),
            details=exc.details,
        )

    res = verify_activation_token(
        token_string,
        keyring=resolved_keyring,
        expected_product_id=expected_product_id,
        expected_installation_id=inst_id,
        device_private_key_b64=dev_priv,
        now=now,
        data_dir=data_dir,
    )
    if res.valid and save:
        tok_path = get_license_token_path(product_id=expected_product_id, data_dir=data_dir)
        tok_path.parent.mkdir(parents=True, exist_ok=True)
        tok_path.write_text(token_string.strip() + "\n", encoding="utf-8")
    return res


def reset_password_with_token(
    token_string: str,
    new_password: str,
    *,
    keyring_path: Optional[Union[str, Path]] = None,
    keyring: Optional[Mapping[str, Union[str, Mapping[str, Any]]]] = None,
    expected_product_id: str,
    data_dir: Optional[Union[str, Path]] = None,
    now: Optional[datetime] = None,
) -> Tuple[bool, str, str]:
    now_dt = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    try:
        resolved_keyring, _ = _resolve_or_seed_keyring(
            keyring=keyring,
            keyring_path=keyring_path,
            product_id=expected_product_id,
            data_dir=data_dir,
        )
    except Exception as exc:
        return False, "MISSING_KEYRING", str(exc)

    inst_id = get_or_create_installation_id(product_id=expected_product_id, data_dir=data_dir)
    try:
        _, dev_priv = get_or_create_device_keypair(product_id=expected_product_id, data_dir=data_dir)
    except ShieldVerificationError as exc:
        return VerificationResult(
            valid=False,
            code=exc.code,
            message=exc.message,
            checked_at=to_iso_utc((now or datetime.now(timezone.utc)).astimezone(timezone.utc)),
            details=exc.details,
        )

    ok, err_code, err_msg, _, payload = verify_and_decrypt_response_token(
        token_string,
        keyring=resolved_keyring,
        expected_installation_id=inst_id,
        device_private_key_b64=dev_priv,
        expected_type="TFRST2",
    )
    if not ok or payload is None:
        return False, err_code, err_msg

    if payload.get("schemaVersion") != TOKEN_VERSION or payload.get("action") != "reset-password":
        return False, "MALFORMED_PAYLOAD", "Password reset token payload is invalid."
    if payload.get("productId") != expected_product_id:
        return False, "PRODUCT_MISMATCH", "Password reset token belongs to a different product."
    if payload.get("installationId") != inst_id:
        return False, "INSTALLATION_MISMATCH", "Password reset token belongs to a different installation."

    try:
        expires_dt = parse_iso_utc(str(payload.get("expiresAt", "")))
    except Exception:
        return False, "INVALID_TIMESTAMP", "Invalid expiresAt in reset token."

    if now_dt >= expires_dt:
        return False, "LICENSE_EXPIRED", f'Password reset token expired at {payload.get("expiresAt")}.'

    nonce = str(payload.get("challengeNonce", ""))
    ok_nonce, nonce_msg = consume_pending_challenge(
        nonce, "reset-password", product_id=expected_product_id, data_dir=data_dir, now=now_dt
    )
    if not ok_nonce:
        return False, "NONCE_UNKNOWN_OR_REUSED", nonce_msg

    set_admin_password(new_password, product_id=expected_product_id, data_dir=data_dir)
    return True, "VALID", "Password updated successfully."


def update_keyring_with_token(
    token_string: str,
    *,
    keyring_path: Optional[Union[str, Path]] = None,
    expected_product_id: str,
    data_dir: Optional[Union[str, Path]] = None,
    now: Optional[datetime] = None,
) -> Tuple[bool, str, str]:
    now_dt = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    try:
        resolved_keyring, kr_path = _resolve_or_seed_keyring(
            keyring=None,
            keyring_path=keyring_path,
            product_id=expected_product_id,
            data_dir=data_dir,
        )
    except Exception as exc:
        return False, "MISSING_KEYRING", str(exc)
    inst_id = get_or_create_installation_id(product_id=expected_product_id, data_dir=data_dir)
    try:
        _, dev_priv = get_or_create_device_keypair(product_id=expected_product_id, data_dir=data_dir)
    except ShieldVerificationError as exc:
        return VerificationResult(
            valid=False,
            code=exc.code,
            message=exc.message,
            checked_at=to_iso_utc((now or datetime.now(timezone.utc)).astimezone(timezone.utc)),
            details=exc.details,
        )

    ok, err_code, err_msg, _, payload = verify_and_decrypt_response_token(
        token_string,
        keyring=resolved_keyring,
        expected_installation_id=inst_id,
        device_private_key_b64=dev_priv,
        expected_type="TFKEY2",
    )
    if not ok or payload is None:
        return False, err_code, err_msg

    if payload.get("schemaVersion") != TOKEN_VERSION or payload.get("action") != "rotate-key":
        return False, "MALFORMED_PAYLOAD", "Key update token payload is invalid."
    if payload.get("productId") != expected_product_id:
        return False, "PRODUCT_MISMATCH", "Key update token belongs to a different product."
    if payload.get("installationId") != inst_id:
        return False, "INSTALLATION_MISMATCH", "Key update token belongs to a different installation."

    try:
        expires_dt = parse_iso_utc(str(payload.get("expiresAt", "")))
    except Exception:
        return False, "INVALID_TIMESTAMP", "Invalid expiresAt in key update token."
    if now_dt >= expires_dt:
        return False, "LICENSE_EXPIRED", "Key update token has expired."

    updates = payload.get("updates")
    if not isinstance(updates, dict):
        return False, "MALFORMED_PAYLOAD", "Key update token missing 'updates' map."

    nonce = str(payload.get("challengeNonce", ""))
    ok_nonce, nonce_msg = consume_pending_challenge(
        nonce, "rotate-key", product_id=expected_product_id, data_dir=data_dir, now=now_dt
    )
    if not ok_nonce:
        return False, "NONCE_UNKNOWN_OR_REUSED", nonce_msg

    raw_doc = json.loads(kr_path.read_text(encoding="utf-8"))
    for k_id, k_entry in updates.items():
        if isinstance(k_entry, dict) and isinstance(k_entry.get("publicKey"), str):
            raw_doc["keys"][k_id] = {
                "publicKey": k_entry["publicKey"],
                "status": str(k_entry.get("status", "active")),
            }
    kr_path.write_text(json.dumps(raw_doc, indent=2) + "\n", encoding="utf-8")
    return True, "VALID", f"Updated {len(updates)} key(s) in keyring."


def verify_license_json(
    raw_license_or_token: str,
    *,
    keyring: Optional[Mapping[str, Union[str, Mapping[str, Any]]]],
    expected_product_id: str,
    expected_installation_id: str,
    device_private_key_b64: Optional[str] = None,
    now: Optional[datetime] = None,
    clock_skew_seconds: float = 300.0,
    enforce_clock_rollback: bool = True,
    data_dir: Optional[Union[str, Path]] = None,
    clock_state_path: Optional[Union[str, Path]] = None,
    clock_rollback_tolerance_seconds: float = DEFAULT_CLOCK_ROLLBACK_TOLERANCE_SECONDS,
) -> VerificationResult:
    if is_compact_response_token(raw_license_or_token):
        return verify_activation_token(
            raw_license_or_token,
            keyring=keyring,
            expected_product_id=expected_product_id,
            expected_installation_id=expected_installation_id,
            device_private_key_b64=device_private_key_b64,
            now=now,
            clock_skew_seconds=clock_skew_seconds,
            enforce_clock_rollback=enforce_clock_rollback,
            data_dir=data_dir,
            clock_state_path=clock_state_path,
            clock_rollback_tolerance_seconds=clock_rollback_tolerance_seconds,
        )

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

    try:
        envelope = json.loads(raw_license_or_token)
    except Exception:
        return fail("MALFORMED_LICENSE_ENVELOPE", "License file is not valid JSON.")

    if isinstance(envelope, dict) and isinstance(envelope.get("token"), str):
        return verify_activation_token(
            envelope["token"],
            keyring=keyring,
            expected_product_id=expected_product_id,
            expected_installation_id=expected_installation_id,
            device_private_key_b64=device_private_key_b64,
            now=now,
            clock_skew_seconds=clock_skew_seconds,
            enforce_clock_rollback=enforce_clock_rollback,
            data_dir=data_dir,
            clock_state_path=clock_state_path,
            clock_rollback_tolerance_seconds=clock_rollback_tolerance_seconds,
        )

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

    ok_key, pub_key, key_err_code, key_err_msg = _resolve_public_key(
        keyring, payload.get("keyId")
    )
    if not ok_key or pub_key is None:
        return fail(key_err_code, key_err_msg, {"keyId": payload.get("keyId")})

    sig_bytes = _decode_base64url_strict(signature_b64)
    if sig_bytes is None or len(sig_bytes) != 64:
        return fail("INVALID_SIGNATURE", "License signature encoding or length is invalid.")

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

    return _validate_common_business_rules(
        payload,
        expected_product_id=expected_product_id,
        expected_installation_id=expected_installation_id,
        now_dt=now_dt,
        checked_at=checked_at,
        clock_skew_seconds=clock_skew_seconds,
        enforce_clock_rollback=enforce_clock_rollback,
        data_dir=data_dir,
        clock_state_path=clock_state_path,
        clock_rollback_tolerance_seconds=clock_rollback_tolerance_seconds,
    )


def verify_license_file(
    license_path: Optional[Union[str, Path]] = None,
    *,
    keyring: Optional[Mapping[str, Union[str, Mapping[str, Any]]]] = None,
    keyring_path: Optional[Union[str, Path]] = None,
    expected_product_id: str,
    expected_installation_id: Optional[str] = None,
    now: Optional[datetime] = None,
    enforce_clock_rollback: bool = True,
    data_dir: Optional[Union[str, Path]] = None,
    clock_state_path: Optional[Union[str, Path]] = None,
    clock_rollback_tolerance_seconds: float = DEFAULT_CLOCK_ROLLBACK_TOLERANCE_SECONDS,
) -> VerificationResult:
    now_dt = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    checked_at = to_iso_utc(now_dt)

    try:
        resolved_keyring, _ = _resolve_or_seed_keyring(
            keyring=keyring,
            keyring_path=keyring_path,
            product_id=expected_product_id,
            data_dir=data_dir,
        )
    except Exception as exc:
        return VerificationResult(
            valid=False,
            code="MISSING_KEYRING",
            message=f"Could not load keyring: {exc}",
            checked_at=checked_at,
        )

    token_fallback = get_license_token_path(product_id=expected_product_id, data_dir=data_dir)
    chosen_path: Optional[Path] = None
    if license_path is not None and Path(license_path).exists():
        chosen_path = Path(license_path)
    elif token_fallback.exists():
        chosen_path = token_fallback
    elif license_path is not None:
        chosen_path = Path(license_path)

    if chosen_path is None or not chosen_path.exists():
        target = str(chosen_path.resolve()) if chosen_path else str(token_fallback)
        return VerificationResult(
            valid=False,
            code="LICENSE_FILE_NOT_FOUND",
            message=f"License file or activation token not found at {target}.",
            checked_at=checked_at,
        )

    try:
        raw_text = chosen_path.read_text(encoding="utf-8")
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
    try:
        _, dev_priv = get_or_create_device_keypair(
            product_id=expected_product_id,
            data_dir=data_dir,
        )
    except ShieldVerificationError as exc:
        return VerificationResult(
            valid=False,
            code=exc.code,
            message=exc.message,
            checked_at=checked_at,
            details=exc.details,
        )

    return verify_license_json(
        raw_text,
        keyring=resolved_keyring,
        expected_product_id=expected_product_id,
        expected_installation_id=inst_id,
        device_private_key_b64=dev_priv,
        now=now_dt,
        enforce_clock_rollback=enforce_clock_rollback,
        data_dir=data_dir,
        clock_state_path=clock_state_path,
        clock_rollback_tolerance_seconds=clock_rollback_tolerance_seconds,
    )


def require_license_file(
    license_path: Optional[Union[str, Path]] = None,
    **kwargs: Any,
) -> Dict[str, Any]:
    result = verify_license_file(license_path, **kwargs)
    if not result.valid or result.license is None:
        raise ShieldVerificationError(result.code, result.message, result.details)
    return result.license
