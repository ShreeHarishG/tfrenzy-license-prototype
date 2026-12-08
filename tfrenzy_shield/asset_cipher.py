"""TFENC1 chunked AES-256-GCM authenticated asset encryption & zero-disk memory decryption."""

from __future__ import annotations

import base64
import ctypes
import hashlib
import io
import json
import math
import os
import re
import struct
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, Mapping, Optional, Tuple, Union

import rfc8785
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .errors import ShieldVerificationError

TFENC_MAGIC = b"TFENC001"
TFENC_ALG = "aes-256-gcm-chunked"
TFENC_DEFAULT_CHUNK_SIZE = 4 * 1024 * 1024  # 4 MiB
TFENC_MIN_CHUNK_SIZE = 4096
TFENC_MAX_CHUNK_SIZE = 64 * 1024 * 1024
TFENC_MAX_HEADER_BYTES = 64 * 1024
TFENC_TAG_BYTES = 16
TFENC_SUFFIX = ".tfenc"

_BASE64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_PT_EXTS = {".pt", ".pth", ".bin", ".ckpt"}
_PICKLE_EXTS = {".pkl", ".pickle"}
_IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".bmp", ".tif", ".tiff", ".gif"}
_ALLOWED_ASSET_TYPES = {"pt", "safetensors", "pickle", "image", "raw"}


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


def infer_asset_type(file_path: Union[str, Path]) -> str:
    """Infers TFrenzy asset type from filename extension."""
    name = Path(file_path).name
    if name.lower().endswith(TFENC_SUFFIX):
        name = name[: -len(TFENC_SUFFIX)]
    ext = Path(name).suffix.lower()
    if ext == ".safetensors":
        return "safetensors"
    if ext in _PT_EXTS:
        return "pt"
    if ext in _PICKLE_EXTS:
        return "pickle"
    if ext in _IMAGE_EXTS:
        return "image"
    return "raw"


def wipe_bytearray(buf: Optional[bytearray]) -> None:
    """Deterministically overwrites a mutable bytearray with zeros."""
    if buf is None or len(buf) == 0:
        return
    try:
        arr = (ctypes.c_char * len(buf)).from_buffer(buf)
        ctypes.memset(arr, 0, len(buf))
    except Exception:
        buf[:] = b"\x00" * len(buf)


class BytearrayStream(io.RawIOBase):
    """Zero-copy seekable binary stream backed directly by a mutable bytearray."""

    def __init__(self, buf: bytearray) -> None:
        self._buf = buf
        self._mv: Optional[memoryview] = memoryview(buf)
        self._pos = 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if self.closed or self._mv is None:
            raise ValueError("I/O operation on closed stream.")
        if whence == io.SEEK_SET:
            target = offset
        elif whence == io.SEEK_CUR:
            target = self._pos + offset
        elif whence == io.SEEK_END:
            target = len(self._mv) + offset
        else:
            raise ValueError(f"Invalid whence: {whence}")
        if target < 0:
            raise ValueError("Negative seek position.")
        self._pos = target
        return self._pos

    def tell(self) -> int:
        if self.closed:
            raise ValueError("I/O operation on closed stream.")
        return self._pos

    def readinto(self, b: Any) -> int:
        if self.closed or self._mv is None:
            raise ValueError("I/O operation on closed stream.")
        if self._pos >= len(self._mv):
            return 0
        out_mv = memoryview(b).cast("B")
        n = min(len(out_mv), len(self._mv) - self._pos)
        out_mv[:n] = self._mv[self._pos : self._pos + n]
        self._pos += n
        out_mv.release()
        return n

    def readall(self) -> bytes:
        if self.closed or self._mv is None:
            raise ValueError("I/O operation on closed stream.")
        data = self._mv[self._pos :].tobytes()
        self._pos = len(self._mv)
        return data

    def close(self) -> None:
        if self._mv is not None:
            self._mv.release()
            self._mv = None
        super().close()


@contextmanager
def open_wiped_stream(buf: bytearray) -> Iterator[io.BufferedReader]:
    """Yields a seekable buffered reader over `buf` and wipes `buf` on exit."""
    raw = BytearrayStream(buf)
    reader = io.BufferedReader(raw, buffer_size=min(max(len(buf), 1), 1024 * 1024))
    try:
        yield reader
    finally:
        try:
            reader.close()
        finally:
            wipe_bytearray(buf)


def _decode_master_key(master_key_b64: str, key_id: str) -> bytearray:
    raw = _b64u_decode_strict(master_key_b64.strip())
    if raw is None or len(raw) != 32:
        raise ShieldVerificationError(
            "DECRYPTION_FAILED",
            f'Asset master key "{key_id}" must decode to 32 bytes.',
        )
    return bytearray(raw)


def _derive_file_dek(
    master_key: bytearray,
    file_salt: bytes,
    product_id: str,
    key_id: str,
    original_name: str,
) -> bytearray:
    info = f"tfenc1|{product_id}|{key_id}|{original_name}".encode("utf-8")
    dek_bytes = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=file_salt,
        info=info,
    ).derive(bytes(master_key))
    return bytearray(dek_bytes)


def _chunk_nonce_and_aad(
    nonce_prefix: bytes,
    header_digest: bytes,
    chunk_index: int,
    is_final: bool,
) -> Tuple[bytes, bytes]:
    final_byte = 1 if is_final else 0
    suffix = struct.pack(">IB", chunk_index, final_byte)
    return nonce_prefix + suffix, header_digest + suffix


def _parse_and_validate_header(raw_header_bytes: bytes) -> Tuple[Dict[str, Any], bytes, bytes, bytes]:
    try:
        header = json.loads(raw_header_bytes.decode("utf-8"))
    except Exception as exc:
        raise ShieldVerificationError("MALFORMED_PAYLOAD", f"Invalid TFENC header JSON: {exc}")

    if not isinstance(header, dict):
        raise ShieldVerificationError("MALFORMED_PAYLOAD", "TFENC header must be a JSON object.")

    expected_keys = {
        "v",
        "alg",
        "productId",
        "keyId",
        "assetType",
        "originalName",
        "chunkSize",
        "plaintextSize",
        "chunkCount",
        "fileSalt",
        "noncePrefix",
    }
    if set(header.keys()) != expected_keys:
        raise ShieldVerificationError("MALFORMED_PAYLOAD", "TFENC header has missing or unexpected fields.")

    if header.get("v") != 1 or header.get("alg") != TFENC_ALG:
        raise ShieldVerificationError("UNSUPPORTED_SCHEMA_VERSION", "Unsupported TFENC asset format or version.")

    for s_key in ("productId", "keyId", "originalName"):
        s_val = header.get(s_key)
        if not isinstance(s_val, str) or not s_val.strip():
            raise ShieldVerificationError("MALFORMED_PAYLOAD", f"TFENC header '{s_key}' must be non-empty.")

    if header.get("assetType") not in _ALLOWED_ASSET_TYPES:
        raise ShieldVerificationError("MALFORMED_PAYLOAD", "TFENC header has invalid assetType.")

    chunk_size = header.get("chunkSize")
    plaintext_size = header.get("plaintextSize")
    chunk_count = header.get("chunkCount")
    if (
        not isinstance(chunk_size, int)
        or isinstance(chunk_size, bool)
        or chunk_size < TFENC_MIN_CHUNK_SIZE
        or chunk_size > TFENC_MAX_CHUNK_SIZE
        or not isinstance(plaintext_size, int)
        or isinstance(plaintext_size, bool)
        or plaintext_size < 0
        or not isinstance(chunk_count, int)
        or isinstance(chunk_count, bool)
        or chunk_count < 1
    ):
        raise ShieldVerificationError("MALFORMED_PAYLOAD", "TFENC header numeric bounds are invalid.")

    expected_chunks = 1 if plaintext_size == 0 else math.ceil(plaintext_size / chunk_size)
    if chunk_count != expected_chunks:
        raise ShieldVerificationError("MALFORMED_PAYLOAD", "TFENC chunkCount does not match size.")

    file_salt = _b64u_decode_strict(str(header.get("fileSalt", "")))
    nonce_prefix = _b64u_decode_strict(str(header.get("noncePrefix", "")))
    if file_salt is None or len(file_salt) != 16 or nonce_prefix is None or len(nonce_prefix) != 7:
        raise ShieldVerificationError("MALFORMED_PAYLOAD", "TFENC header has invalid salt or noncePrefix.")

    header_digest = hashlib.sha256(raw_header_bytes).digest()
    return header, file_salt, nonce_prefix, header_digest


def generate_asset_key_b64() -> str:
    """Generates a cryptographically random 256-bit asset master key (base64url)."""
    return _b64u_encode(os.urandom(32))


def convert_pt_to_safetensors(
    pt_path: Union[str, Path],
    out_path: Optional[Union[str, Path]] = None,
) -> Path:
    """
    Converts a pure tensor state_dict `.pt`/`.pth`/`.bin` checkpoint into `.safetensors` format.
    """
    import torch
    from safetensors.torch import save_file

    src = Path(pt_path).resolve()
    dst = Path(out_path).resolve() if out_path else src.with_suffix(".safetensors")
    loaded = torch.load(str(src), map_location="cpu", weights_only=True)
    if not isinstance(loaded, dict):
        raise ValueError(
            f"{src.name} is not a state_dict dict; encrypt the .pt file directly with TFENC1 instead."
        )
    candidate = loaded
    for nested_key in ("state_dict", "model_state_dict", "model"):
        if isinstance(loaded.get(nested_key), dict):
            candidate = loaded[nested_key]
            break

    tensors = {k: v.contiguous() for k, v in candidate.items() if isinstance(v, torch.Tensor)}
    if not tensors or len(tensors) != len(candidate):
        raise ValueError(
            f"{src.name} contains non-tensor entries; encrypt the .pt file directly with TFENC1 instead."
        )
    dst.parent.mkdir(parents=True, exist_ok=True)
    save_file(tensors, str(dst))
    return dst


def encrypt_asset_file(
    input_path: Union[str, Path],
    output_path: Optional[Union[str, Path]] = None,
    *,
    product_id: str,
    key_id: str,
    master_key_b64: str,
    asset_type: Optional[str] = None,
    original_name: Optional[str] = None,
    chunk_size: int = TFENC_DEFAULT_CHUNK_SIZE,
) -> Dict[str, Any]:
    """Encrypts a file using chunked AES-256-GCM (TFENC1) with bounded RAM."""
    if chunk_size < TFENC_MIN_CHUNK_SIZE or chunk_size > TFENC_MAX_CHUNK_SIZE:
        raise ValueError(f"chunk_size must be between {TFENC_MIN_CHUNK_SIZE} and {TFENC_MAX_CHUNK_SIZE}.")

    in_file = Path(input_path).resolve()
    out_file = Path(output_path).resolve() if output_path else Path(str(in_file) + TFENC_SUFFIX)
    plaintext_size = in_file.stat().st_size
    chunk_count = 1 if plaintext_size == 0 else math.ceil(plaintext_size / chunk_size)

    file_salt = os.urandom(16)
    nonce_prefix = os.urandom(7)
    orig_name = (original_name or in_file.name).strip()

    header: Dict[str, Any] = {
        "v": 1,
        "alg": TFENC_ALG,
        "productId": product_id.strip(),
        "keyId": key_id.strip(),
        "assetType": asset_type or infer_asset_type(in_file),
        "originalName": orig_name,
        "chunkSize": chunk_size,
        "plaintextSize": plaintext_size,
        "chunkCount": chunk_count,
        "fileSalt": _b64u_encode(file_salt),
        "noncePrefix": _b64u_encode(nonce_prefix),
    }
    header_bytes = rfc8785.dumps(header)
    if len(header_bytes) > TFENC_MAX_HEADER_BYTES:
        raise ValueError("TFENC header exceeds max length.")

    header_digest = hashlib.sha256(header_bytes).digest()
    master_key = _decode_master_key(master_key_b64, key_id)
    dek = _derive_file_dek(master_key, file_salt, header["productId"], header["keyId"], orig_name)

    out_file.parent.mkdir(parents=True, exist_ok=True)
    try:
        with in_file.open("rb") as fin, out_file.open("wb") as fout:
            fout.write(TFENC_MAGIC)
            fout.write(struct.pack(">I", len(header_bytes)))
            fout.write(header_bytes)

            if plaintext_size == 0:
                nonce, aad = _chunk_nonce_and_aad(nonce_prefix, header_digest, 0, True)
                enc = Cipher(algorithms.AES(bytes(dek)), modes.GCM(nonce)).encryptor()
                enc.authenticate_additional_data(aad)
                enc.finalize()
                fout.write(enc.tag)
            else:
                for i in range(chunk_count):
                    chunk = fin.read(chunk_size)
                    if not chunk:
                        raise IOError(f"Unexpected EOF reading {in_file}")
                    is_final = i == chunk_count - 1
                    nonce, aad = _chunk_nonce_and_aad(nonce_prefix, header_digest, i, is_final)
                    enc = Cipher(algorithms.AES(bytes(dek)), modes.GCM(nonce)).encryptor()
                    enc.authenticate_additional_data(aad)
                    ct = enc.update(chunk) + enc.finalize()
                    fout.write(ct)
                    fout.write(enc.tag)
    finally:
        wipe_bytearray(master_key)
        wipe_bytearray(dek)

    return header


def read_encrypted_header(enc_path: Union[str, Path]) -> Dict[str, Any]:
    """Reads and validates the TFENC1 header without decrypting the payload."""
    target = Path(enc_path).resolve()
    with target.open("rb") as fh:
        prefix = fh.read(12)
        if len(prefix) != 12 or prefix[:8] != TFENC_MAGIC:
            raise ShieldVerificationError("INVALID_TOKEN_FORMAT", f"Not a TFENC1 file: {target}")
        (header_len,) = struct.unpack(">I", prefix[8:12])
        if header_len <= 0 or header_len > TFENC_MAX_HEADER_BYTES:
            raise ShieldVerificationError("MALFORMED_PAYLOAD", "Invalid TFENC header length.")
        raw_header = fh.read(header_len)
        if len(raw_header) != header_len:
            raise ShieldVerificationError("MALFORMED_PAYLOAD", "Truncated TFENC header.")
    header, _, _, _ = _parse_and_validate_header(raw_header)
    return header


def decrypt_asset_into_buffer(
    enc_path: Union[str, Path],
    *,
    asset_keys: Mapping[str, str],
    expected_product_id: str,
) -> Tuple[Dict[str, Any], bytearray]:
    """
    Streams and authenticates every TFENC1 chunk into a single mutable bytearray in RAM.
    Plaintext never touches disk; callers should wipe the returned bytearray after use.
    """
    target = Path(enc_path).resolve()
    if not target.exists():
        raise ShieldVerificationError("LICENSE_FILE_NOT_FOUND", f"Encrypted asset not found: {target}")

    file_size = target.stat().st_size
    if file_size < 12:
        raise ShieldVerificationError("INVALID_TOKEN_FORMAT", "Encrypted asset file is too small.")

    with target.open("rb") as fh:
        prefix = fh.read(12)
        if len(prefix) != 12 or prefix[:8] != TFENC_MAGIC:
            raise ShieldVerificationError("INVALID_TOKEN_FORMAT", "Missing TFENC001 magic header.")
        (header_len,) = struct.unpack(">I", prefix[8:12])
        if header_len <= 0 or header_len > TFENC_MAX_HEADER_BYTES or 12 + header_len > file_size:
            raise ShieldVerificationError("MALFORMED_PAYLOAD", "Invalid TFENC header length.")
        raw_header = fh.read(header_len)
        if len(raw_header) != header_len:
            raise ShieldVerificationError("MALFORMED_PAYLOAD", "Truncated TFENC header.")

        header, file_salt, nonce_prefix, header_digest = _parse_and_validate_header(raw_header)

        if header["productId"] != expected_product_id:
            raise ShieldVerificationError(
                "PRODUCT_MISMATCH",
                f'Asset "{header["originalName"]}" belongs to product "{header["productId"]}", not "{expected_product_id}".',
            )

        plaintext_size: int = header["plaintextSize"]
        chunk_count: int = header["chunkCount"]
        chunk_size: int = header["chunkSize"]

        expected_total = 12 + header_len + plaintext_size + chunk_count * TFENC_TAG_BYTES
        if file_size != expected_total:
            raise ShieldVerificationError(
                "DECRYPTION_FAILED",
                "Encrypted asset file size mismatch (truncated or trailing data).",
            )

        key_id: str = header["keyId"]
        master_b64 = asset_keys.get(key_id)
        if not master_b64:
            raise ShieldVerificationError(
                "UNKNOWN_KEY_ID",
                f'Active license does not include asset key "{key_id}" needed for {target.name}.',
            )

        master_key = _decode_master_key(master_b64, key_id)
        dek = _derive_file_dek(master_key, file_salt, header["productId"], key_id, header["originalName"])
        output = bytearray(plaintext_size)
        mv = memoryview(output)
        out_offset = 0

        try:
            for i in range(chunk_count):
                is_final = i == chunk_count - 1
                plain_len = (
                    0
                    if plaintext_size == 0
                    else (plaintext_size - i * chunk_size if is_final else chunk_size)
                )
                chunk_bytes = fh.read(plain_len + TFENC_TAG_BYTES)
                if len(chunk_bytes) != plain_len + TFENC_TAG_BYTES:
                    raise ShieldVerificationError("DECRYPTION_FAILED", "Truncated chunk in TFENC file.")

                ct = memoryview(chunk_bytes)[:plain_len]
                tag = chunk_bytes[plain_len:]
                nonce, aad = _chunk_nonce_and_aad(nonce_prefix, header_digest, i, is_final)
                dec = Cipher(algorithms.AES(bytes(dek)), modes.GCM(nonce, tag)).decryptor()
                dec.authenticate_additional_data(aad)
                if plain_len > 0:
                    written = dec.update_into(ct, mv[out_offset : out_offset + plain_len])
                    out_offset += written
                dec.finalize()
                ct.release()

            mv.release()
            return header, output
        except ShieldVerificationError:
            mv.release()
            wipe_bytearray(output)
            raise
        except Exception:
            mv.release()
            wipe_bytearray(output)
            raise ShieldVerificationError(
                "DECRYPTION_FAILED",
                f"Encrypted asset {target.name} failed authentication (tampered or wrong key).",
            )
        finally:
            wipe_bytearray(master_key)
            wipe_bytearray(dek)
