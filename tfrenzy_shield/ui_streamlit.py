"""Drop-in Hikvision-style Activation, Password & Key Recovery UI for Streamlit apps."""

from pathlib import Path
from typing import Any, Dict, Optional, Union

from .password_state import has_admin_password, set_admin_password, verify_admin_password
from .verifier import (
    activate_with_token,
    create_request_code,
    reset_password_with_token,
    update_keyring_with_token,
    verify_license_file,
)


def require_licensed_streamlit_ui(
    *,
    product_id: str,
    keyring_path: Optional[Union[str, Path]] = None,
    license_path: Optional[Union[str, Path]] = None,
    data_dir: Optional[Union[str, Path]] = None,
    require_password: bool = False,
) -> Dict[str, Any]:
    """
    Call right after st.set_page_config(...).
    - If valid license (and password if enabled), returns the verified license dict and renders a sidebar manage button.
    - Otherwise renders the Client Activation & Hikvision-style Recovery UI and calls st.stop().
    """
    import streamlit as st

    req_key_prefix = f"tfrenzy_shield_{product_id}"
    show_mgr = st.session_state.get(f"{req_key_prefix}_manage", False)

    res = verify_license_file(
        license_path,
        keyring_path=keyring_path,
        expected_product_id=product_id,
        data_dir=data_dir,
    )

    pw_set = has_admin_password(product_id=product_id, data_dir=data_dir)
    pw_unlocked = st.session_state.get(f"{req_key_prefix}_pw_ok", False)

    if res.valid and res.license is not None and not show_mgr:
        if require_password and not pw_set:
            st.warning("First-time setup: create a local Admin Password for this app.")
            p1 = st.text_input("New Admin Password", type="password", key=f"{req_key_prefix}_init_p1")
            p2 = st.text_input("Confirm Password", type="password", key=f"{req_key_prefix}_init_p2")
            if st.button("Save Admin Password", type="primary"):
                if len(p1) < 4:
                    st.error("Password must be at least 4 characters.")
                elif p1 != p2:
                    st.error("Passwords do not match.")
                else:
                    set_admin_password(p1, product_id=product_id, data_dir=data_dir)
                    st.session_state[f"{req_key_prefix}_pw_ok"] = True
                    st.rerun()
            st.stop()

        if require_password and pw_set and not pw_unlocked:
            st.subheader("Admin Login")
            pw_in = st.text_input("Enter Admin Password", type="password", key=f"{req_key_prefix}_login_pw")
            c1, c2 = st.columns(2)
            with c1:
                if st.button("Unlock App", type="primary"):
                    if verify_admin_password(pw_in, product_id=product_id, data_dir=data_dir):
                        st.session_state[f"{req_key_prefix}_pw_ok"] = True
                        st.rerun()
                    else:
                        st.error("Incorrect password.")
            with c2:
                if st.button("Forgot Password / Need New Key?"):
                    st.session_state[f"{req_key_prefix}_manage"] = True
                    st.rerun()
            st.stop()

        with st.sidebar:
            st.success(f"Licensed until {res.license['expiresAt'][:10]}")
            if st.button("Manage License / Reset Password", key=f"{req_key_prefix}_open_mgr"):
                st.session_state[f"{req_key_prefix}_manage"] = True
                st.rerun()
        return res.license

    # Render Activation / Password Reset / Key Update UI
    st.warning(f"TFrenzy Shield — {res.code}: {res.message}" if not res.valid else "TFrenzy Shield — License & Recovery Manager")

    tab_act, tab_rst, tab_key = st.tabs(
        ["Activate License", "Forgot Password / Reset", "Update Signing Keys"]
    )

    with tab_act:
        st.caption("1. Copy this Request Code and send it to TFrenzy Vendor Studio:")
        if st.button("Generate Request Code (Activate)", key=f"{req_key_prefix}_gen_act") or not st.session_state.get(f"{req_key_prefix}_code_act"):
            st.session_state[f"{req_key_prefix}_code_act"] = create_request_code(
                action="activate", product_id=product_id, data_dir=data_dir
            )
        st.code(st.session_state[f"{req_key_prefix}_code_act"], language="text")

        tok_in = st.text_area("2. Paste Vendor Activation Token (TFLIC2...)", height=100, key=f"{req_key_prefix}_tok_act")
        if st.button("Activate License", type="primary", key=f"{req_key_prefix}_btn_act"):
            act_res = activate_with_token(
                tok_in,
                keyring_path=keyring_path,
                expected_product_id=product_id,
                data_dir=data_dir,
            )
            if act_res.valid:
                st.success("Activated! Reloading app...")
                st.session_state[f"{req_key_prefix}_manage"] = False
                st.rerun()
            else:
                st.error(f"{act_res.code}: {act_res.message}")

    with tab_rst:
        st.caption("1. Generate a 1-time Password Reset Request Code and send it to TFrenzy:")
        if st.button("Generate Reset Request Code", key=f"{req_key_prefix}_gen_rst"):
            st.session_state[f"{req_key_prefix}_code_rst"] = create_request_code(
                action="reset-password", product_id=product_id, data_dir=data_dir
            )
        if st.session_state.get(f"{req_key_prefix}_code_rst"):
            st.code(st.session_state[f"{req_key_prefix}_code_rst"], language="text")

        rst_tok = st.text_area("2. Paste Vendor Reset Token (TFRST2...)", height=90, key=f"{req_key_prefix}_tok_rst")
        new_pw = st.text_input("3. Set New Password", type="password", key=f"{req_key_prefix}_new_pw")
        if st.button("Reset Password", type="primary", key=f"{req_key_prefix}_btn_rst"):
            ok, code, msg = reset_password_with_token(
                rst_tok,
                new_pw,
                keyring_path=keyring_path,
                expected_product_id=product_id,
                data_dir=data_dir,
            )
            if ok:
                st.success(msg)
                st.session_state[f"{req_key_prefix}_pw_ok"] = True
                st.session_state[f"{req_key_prefix}_manage"] = False
                st.session_state.pop(f"{req_key_prefix}_code_rst", None)
                st.rerun()
            else:
                st.error(f"{code}: {msg}")

    with tab_key:
        st.caption("1. Generate a Key Update Request Code and send it to TFrenzy:")
        if st.button("Generate Key Update Code", key=f"{req_key_prefix}_gen_key"):
            st.session_state[f"{req_key_prefix}_code_key"] = create_request_code(
                action="rotate-key", product_id=product_id, data_dir=data_dir
            )
        if st.session_state.get(f"{req_key_prefix}_code_key"):
            st.code(st.session_state[f"{req_key_prefix}_code_key"], language="text")

        key_tok = st.text_area("2. Paste Vendor Key Update Token (TFKEY2...)", height=90, key=f"{req_key_prefix}_tok_key")
        if st.button("Apply Keyring Update", type="primary", key=f"{req_key_prefix}_btn_key"):
            ok, code, msg = update_keyring_with_token(
                key_tok,
                keyring_path=keyring_path,
                expected_product_id=product_id,
                data_dir=data_dir,
            )
            if ok:
                st.success(msg)
                st.session_state.pop(f"{req_key_prefix}_code_key", None)
            else:
                st.error(f"{code}: {msg}")

    if res.valid and st.button("Back to App", key=f"{req_key_prefix}_back"):
        st.session_state[f"{req_key_prefix}_manage"] = False
        st.rerun()

    st.stop()
    return {}
