"""TFrenzy Shield v0.23 Python offline license verifier, token SDK & zero-disk asset runtime."""

from .asset_cipher import (
    TFENC_ALG,
    TFENC_DEFAULT_CHUNK_SIZE,
    TFENC_MAGIC,
    TFENC_SUFFIX,
    convert_pt_to_safetensors,
    decrypt_asset_into_buffer,
    encrypt_asset_file,
    generate_asset_key_b64,
    infer_asset_type,
    open_wiped_stream,
    read_encrypted_header,
    wipe_bytearray,
)
from .clock_state import check_and_advance_clock_state, get_clock_state_path
from .device import get_installation_id_path, get_or_create_installation_id
from .device_keys import get_device_key_path, get_or_create_device_keypair
from .errors import ShieldVerificationError
from .password_state import has_admin_password, set_admin_password, verify_admin_password
from .runtime import ShieldRuntime
from .ui_streamlit import require_licensed_streamlit_ui
from .verifier import (
    SUPPORTED_SCHEMA_VERSION,
    VerificationResult,
    activate_with_token,
    create_request_code,
    get_bundled_keyring_path,
    get_license_token_path,
    get_local_keyring_path,
    load_keyring,
    require_license_file,
    reset_password_with_token,
    update_keyring_with_token,
    verify_activation_token,
    verify_license_file,
    verify_license_json,
)

__all__ = [
    "SUPPORTED_SCHEMA_VERSION",
    "ShieldRuntime",
    "ShieldVerificationError",
    "TFENC_ALG",
    "TFENC_DEFAULT_CHUNK_SIZE",
    "TFENC_MAGIC",
    "TFENC_SUFFIX",
    "VerificationResult",
    "activate_with_token",
    "check_and_advance_clock_state",
    "convert_pt_to_safetensors",
    "create_request_code",
    "decrypt_asset_into_buffer",
    "encrypt_asset_file",
    "generate_asset_key_b64",
    "get_bundled_keyring_path",
    "get_clock_state_path",
    "get_device_key_path",
    "get_installation_id_path",
    "get_license_token_path",
    "get_local_keyring_path",
    "get_or_create_device_keypair",
    "get_or_create_installation_id",
    "has_admin_password",
    "infer_asset_type",
    "load_keyring",
    "open_wiped_stream",
    "read_encrypted_header",
    "require_license_file",
    "require_licensed_streamlit_ui",
    "reset_password_with_token",
    "set_admin_password",
    "update_keyring_with_token",
    "verify_activation_token",
    "verify_admin_password",
    "verify_license_file",
    "verify_license_json",
    "wipe_bytearray",
]
