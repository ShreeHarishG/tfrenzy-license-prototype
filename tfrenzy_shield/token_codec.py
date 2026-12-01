"""Compact encrypted + Ed25519-signed v0.22 token codec (TFREQ1 / TFLIC2 / TFRST2 / TFKEY2)."""

import base64
import json
import re
from typing import Any, Dict, Mapping, Optional, Tuple, Union

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

TOKEN_VERSION = "2.2"
REQUEST_PREFIX = "TFREQ1."
_HKDF_SALT = b"tfrenzy-shield-v2.2"
_BASE64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode_strict(val: str) -> Optional[bytes]:
    if not val or not _BASE64URL_RE.match(val):
        return None
    padded = val + "=" * ((4 - len(val) % 4) % 4)
    try:
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception:
        return None
    if _b64u_encode(decoded) != val:
        return None
    return decoded


def is_compact_response_token(value: str) -> bool:
    s = value.strip()
    return s.startswith("TFLIC2.") or s.startswith("TFRST2.") or s.startswith("TFKEY2.")


def encode_request_code(
    *,
    action: str,
    product_id: str,
    installation_id: str,
    device_public_key_b64: str,
    challenge_nonce: str,
    created_at: str,
) -> str:
    payload = {
        "v": TOKEN_VERSION,
        "action": action,
        "productId": product_id,
        "installationId": installation_id,
        "devicePublicKey": device_public_key_b64,
        "challengeNonce": challenge_nonce,
        "createdAt": created_at,
    }
    return f"{REQUEST_PREFIX}{_b64u_encode(rfc8785.dumps(payload))}"


def verify_and_decrypt_response_token(
    token_string: str,
    *,
    keyring: Optional[Mapping[str, Union[str, Mapping[str, Any]]]],
    expected_installation_id: str,
    device_private_key_b64: str,
    expected_type: Optional[str] = None,
) -> Tuple[bool, str, str, Optional[str], Optional[Dict[str, Any]]]:
    """Returns (ok, code, message, token_type, decrypted_payload)."""
    s = token_string.strip()
    if "." not in s:
        return False, "INVALID_TOKEN_FORMAT", "Token is missing a type prefix.", None, None

    prefix, body_b64 = s.split(".", 1)
    if prefix not in ("TFLIC2", "TFRST2", "TFKEY2"):
        return False, "INVALID_TOKEN_FORMAT", f'Unsupported token prefix "{prefix}".', None, None

    if expected_type and prefix != expected_type:
        return (
            False,
            "INVALID_TOKEN_FORMAT",
            f"Expected a {expected_type} token, received {prefix}.",
            None,
            None,
        )

    env_bytes = _b64u_decode_strict(body_b64)
    if env_bytes is None:
        return False, "INVALID_TOKEN_FORMAT", "Token body is not valid base64url.", None, None

    try:
        envelope = json.loads(env_bytes.decode("utf-8"))
    except Exception:
        return False, "INVALID_TOKEN_FORMAT", "Token body is not valid JSON.", None, None

    if (
        not isinstance(envelope, dict)
        or set(envelope.keys()) != {"header", "signature"}
        or not isinstance(envelope.get("header"), dict)
        or not isinstance(envelope.get("signature"), str)
    ):
        return False, "INVALID_TOKEN_FORMAT", "Token envelope structure is invalid.", None, None

    header = envelope["header"]
    expected_hdr_keys = {
        "v",
        "type",
        "keyId",
        "ephemeralPublicKey",
        "iv",
        "ciphertext",
        "authTag",
    }
    if (
        set(header.keys()) != expected_hdr_keys
        or header.get("v") != TOKEN_VERSION
        or header.get("type") != prefix
    ):
        return False, "INVALID_TOKEN_FORMAT", "Token header is invalid.", None, None

    if not keyring:
        return False, "MISSING_KEYRING", "Trusted public keyring is missing or empty.", None, None

    key_id = header.get("keyId")
    if not isinstance(key_id, str) or not key_id.strip():
        return False, "MISSING_KEY_ID", "Token header is missing keyId.", None, None
    key_id = key_id.strip()

    if key_id not in keyring:
        return False, "UNKNOWN_KEY_ID", f'Key ID "{key_id}" is not in trusted keyring.', None, None

    entry = keyring[key_id]
    pem = entry if isinstance(entry, str) else str(entry.get("publicKey", ""))
    status = "active" if isinstance(entry, str) else str(entry.get("status", "active"))
    if status == "revoked":
        return False, "REVOKED_KEY_ID", f'Key ID "{key_id}" has been revoked.', None, None

    try:
        pub_key = serialization.load_pem_public_key(pem.encode("utf-8"))
        if not isinstance(pub_key, Ed25519PublicKey):
            return False, "INVALID_PUBLIC_KEY", "Expected an Ed25519 public key.", None, None
    except Exception as exc:
        return False, "INVALID_PUBLIC_KEY", f"Invalid public key PEM: {exc}", None, None

    sig_bytes = _b64u_decode_strict(envelope["signature"])
    if sig_bytes is None or len(sig_bytes) != 64:
        return False, "INVALID_SIGNATURE", "Token signature encoding or length is invalid.", None, None

    try:
        header_jcs = rfc8785.dumps(header)
        pub_key.verify(sig_bytes, header_jcs)
    except InvalidSignature:
        return False, "INVALID_SIGNATURE", "Token Ed25519 signature verification failed.", None, None
    except Exception as exc:
        return False, "INVALID_TOKEN_FORMAT", f"Header verification error: {exc}", None, None

    iv = _b64u_decode_strict(str(header["iv"]))
    ciphertext = _b64u_decode_strict(str(header["ciphertext"]))
    auth_tag = _b64u_decode_strict(str(header["authTag"]))
    eph_pub_raw = _b64u_decode_strict(str(header["ephemeralPublicKey"]))
    dev_priv_raw = _b64u_decode_strict(device_private_key_b64)

    if (
        iv is None
        or len(iv) != 12
        or ciphertext is None
        or auth_tag is None
        or len(auth_tag) != 16
        or eph_pub_raw is None
        or len(eph_pub_raw) != 32
        or dev_priv_raw is None
        or len(dev_priv_raw) != 32
    ):
        return False, "INVALID_TOKEN_FORMAT", "Encrypted token parameters are invalid.", None, None

    try:
        dev_priv = X25519PrivateKey.from_private_bytes(dev_priv_raw)
        eph_pub = X25519PublicKey.from_public_bytes(eph_pub_raw)
        shared_secret = dev_priv.exchange(eph_pub)

        info = f"{header['type']}:{key_id}:{expected_installation_id}".encode("utf-8")
        aes_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=_HKDF_SALT,
            info=info,
        ).derive(shared_secret)

        aad = f"{header['type']}|{key_id}|{header['ephemeralPublicKey']}".encode("utf-8")
        plaintext = AESGCM(aes_key).decrypt(iv, ciphertext + auth_tag, aad)
    except Exception:
        return (
            False,
            "DECRYPTION_FAILED",
            "Could not decrypt token for this installation (wrong device or corrupted token).",
            None,
            None,
        )

    try:
        payload = json.loads(plaintext.decode("utf-8"))
        if not isinstance(payload, dict):
            return False, "MALFORMED_PAYLOAD", "Decrypted token payload must be a JSON object.", None, None
    except Exception:
        return False, "MALFORMED_PAYLOAD", "Decrypted token payload is not valid JSON.", None, None

    return True, "OK", "Token decrypted and verified.", prefix, payload
