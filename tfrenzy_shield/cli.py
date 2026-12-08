"""CLI for tfrenzy_shield Python verifier, asset runtime & lockdown tools (v0.24)."""

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from .asset_cipher import (
    TFENC_SUFFIX,
    convert_pt_to_safetensors,
    encrypt_asset_file,
    read_encrypted_header,
)
from .device import get_or_create_installation_id
from .errors import ShieldVerificationError
from .folder_lock import (
    build_native_shield_extensions,
    check_native_build_capabilities,
    lock_production_folder,
)
from .hardware import get_hardware_fingerprint
from .inference_server import start_yolo_inference_server
from .runtime import ShieldRuntime
from .ui_client import require_licensed_client_ui
from .verifier import (
    activate_with_token,
    create_request_code,
    reset_password_with_token,
    verify_license_file,
)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="tfrenzy_shield",
        description="TFrenzy Shield v0.22 Python offline license verifier & token CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    id_cmd = sub.add_parser("device-id", help="Show or create local installation ID")
    id_cmd.add_argument("--product", default="default-app")
    id_cmd.add_argument("--data-dir")

    req_cmd = sub.add_parser("request-code", help="Generate TFREQ1... code for Vendor Studio")
    req_cmd.add_argument("--product", required=True)
    req_cmd.add_argument("--action", default="activate", choices=["activate", "reset-password", "rotate-key"])
    req_cmd.add_argument("--data-dir")

    act_cmd = sub.add_parser("activate", help="Activate using a TFLIC2... token from Vendor Studio")
    act_cmd.add_argument("--token", required=True)
    act_cmd.add_argument("--keyring")
    act_cmd.add_argument("--product", required=True)
    act_cmd.add_argument("--data-dir")

    rst_cmd = sub.add_parser("reset-password", help="Reset local password using a TFRST2... token")
    rst_cmd.add_argument("--token", required=True)
    rst_cmd.add_argument("--new-password", required=True)
    rst_cmd.add_argument("--keyring")
    rst_cmd.add_argument("--product", required=True)
    rst_cmd.add_argument("--data-dir")

    ver_cmd = sub.add_parser("verify", help="Verify a license.json or saved TFLIC2 token")
    ver_cmd.add_argument("--license")
    ver_cmd.add_argument("--keyring")
    ver_cmd.add_argument("--product", required=True)
    ver_cmd.add_argument("--installation")
    ver_cmd.add_argument("--data-dir")

    enc_cmd = sub.add_parser("encrypt-asset", help="Encrypt a .pt/.safetensors/image/raw file or folder into .tfenc")
    enc_cmd.add_argument("--in", dest="input_path", required=True)
    enc_cmd.add_argument("--out", dest="output_path")
    enc_cmd.add_argument("--product", required=True)
    enc_cmd.add_argument("--key-id", default="ak-1")
    enc_cmd.add_argument("--asset-key", required=True, help="32-byte base64url asset master key (from Vendor Studio)")
    enc_cmd.add_argument("--convert-safetensors", action="store_true", help="Convert .pt state_dicts to .safetensors before encrypting")
    enc_cmd.add_argument("--delete-source", action="store_true", help="Remove unencrypted source file after encrypting")

    ins_cmd = sub.add_parser("inspect-asset", help="Inspect TFENC1 metadata header of a .tfenc file")
    ins_cmd.add_argument("path")

    run_cmd = sub.add_parser("run", help="Verify license and execute an encrypted .py.tfenc script in RAM")
    run_cmd.add_argument("--product", required=True)
    run_cmd.add_argument("--keyring")
    run_cmd.add_argument("--license")
    run_cmd.add_argument("--data-dir")
    run_cmd.add_argument("--ui", action="store_true", help="Open Client Activation UI automatically if not licensed")
    run_cmd.add_argument("--require-password", action="store_true", help="Require local admin password via Client UI")
    run_cmd.add_argument("script", help="Path to protected .py.tfenc script")
    run_cmd.add_argument("script_args", nargs=argparse.REMAINDER, help="Arguments passed to the script (prefix with --)")

    ui_cmd = sub.add_parser("ui", help="Open zero-bloat Client Activation, Password & Recovery UI window")
    ui_cmd.add_argument("--product", required=True)
    ui_cmd.add_argument("--keyring")
    ui_cmd.add_argument("--license")
    ui_cmd.add_argument("--data-dir")
    ui_cmd.add_argument("--require-password", action="store_true")

    sub.add_parser("hardware-id", help="Show current hardware fingerprint")

    lock_cmd = sub.add_parser("lock-folder", help="Generate or apply OS folder ACL lockdown for production")
    lock_cmd.add_argument("--path", required=True, help="Production folder path")
    lock_cmd.add_argument("--service-account", default=r"NT AUTHORITY\SYSTEM")
    lock_cmd.add_argument("--no-admins", action="store_true", help="Exclude Administrators from Windows ACLs")
    lock_cmd.add_argument("--script-out", help="Write lockdown script to this path")
    lock_cmd.add_argument("--apply", action="store_true", help="Execute Windows icacls lockdown immediately (requires Admin)")

    sub.add_parser("check-native", help="Check if Cython / Nuitka + C compiler are ready for .pyd/.so compilation")

    nat_cmd = sub.add_parser("build-native", help="Compile tfrenzy_shield into native .pyd/.so binaries via Cython")
    nat_cmd.add_argument("--out", required=True, help="Output directory for compiled package")
    nat_cmd.add_argument("--extra", nargs="*", default=[], help="Extra .py files to compile to .pyd/.so")

    srv_cmd = sub.add_parser("serve-yolo", help="Serve an encrypted YOLO .pt.tfenc model from RAM (zero-secret clients)")
    srv_cmd.add_argument("--product", required=True)
    srv_cmd.add_argument("--weights", required=True, help="Path to encrypted YOLO .pt.tfenc")
    srv_cmd.add_argument("--host", default="127.0.0.1")
    srv_cmd.add_argument("--port", type=int, default=8765)
    srv_cmd.add_argument("--api-token", help="Bearer secret (auto-generated if omitted)")
    srv_cmd.add_argument("--keyring")
    srv_cmd.add_argument("--data-dir")

    args = parser.parse_args(argv)

    if args.command == "device-id":
        print(get_or_create_installation_id(product_id=args.product, data_dir=args.data_dir))
        return 0

    if args.command == "request-code":
        print(
            create_request_code(
                action=args.action,
                product_id=args.product,
                data_dir=args.data_dir,
            )
        )
        return 0

    if args.command == "activate":
        res = activate_with_token(
            args.token,
            keyring_path=args.keyring,
            expected_product_id=args.product,
            data_dir=args.data_dir,
        )
        print(json.dumps({"valid": res.valid, "code": res.code, "message": res.message, "license": res.license}, indent=2))
        return 0 if res.valid else 1

    if args.command == "reset-password":
        ok, code, msg = reset_password_with_token(
            args.token,
            args.new_password,
            keyring_path=args.keyring,
            expected_product_id=args.product,
            data_dir=args.data_dir,
        )
        print(json.dumps({"ok": ok, "code": code, "message": msg}, indent=2))
        return 0 if ok else 1

    if args.command == "verify":
        res = verify_license_file(
            args.license,
            keyring_path=args.keyring,
            expected_product_id=args.product,
            expected_installation_id=args.installation,
            data_dir=args.data_dir,
        )
        print(
            json.dumps(
                {
                    "valid": res.valid,
                    "code": res.code,
                    "message": res.message,
                    "checked_at": res.checked_at,
                    "license": res.license,
                    "hasAssetKeys": bool(res.asset_keys),
                    "assetKeyIds": sorted(res.asset_keys.keys()) if res.asset_keys else [],
                    "details": res.details,
                },
                indent=2,
            )
        )
        return 0 if res.valid else 1

    if args.command == "encrypt-asset":
        in_p = Path(args.input_path).resolve()
        if not in_p.exists():
            print(json.dumps({"ok": False, "error": f"Input not found: {in_p}"}))
            return 1

        files = [in_p] if in_p.is_file() else [p for p in in_p.rglob("*") if p.is_file() and not p.name.endswith(TFENC_SUFFIX)]
        out_base = Path(args.output_path).resolve() if args.output_path else None
        encrypted_list = []

        for src in files:
            work_src = src
            cleanup_temp_st = False
            if args.convert_safetensors and src.suffix.lower() in {".pt", ".pth", ".bin", ".ckpt"}:
                st_path = convert_pt_to_safetensors(src)
                work_src = st_path
                cleanup_temp_st = True

            if out_base and in_p.is_file():
                dst = out_base if out_base.name.endswith(TFENC_SUFFIX) else Path(str(out_base) + TFENC_SUFFIX)
            elif out_base:
                rel = work_src.relative_to(in_p) if work_src.is_relative_to(in_p) else Path(work_src.name)
                dst = out_base / Path(str(rel) + TFENC_SUFFIX)
            else:
                dst = Path(str(work_src) + TFENC_SUFFIX)

            header = encrypt_asset_file(
                work_src,
                dst,
                product_id=args.product,
                key_id=args.key_id,
                master_key_b64=args.asset_key,
            )
            encrypted_list.append({"input": str(src), "output": str(dst), "assetType": header["assetType"]})
            if cleanup_temp_st and work_src != src and work_src.exists():
                work_src.unlink()
            if args.delete_source and src.exists():
                src.unlink()

        print(json.dumps({"ok": True, "count": len(encrypted_list), "files": encrypted_list}, indent=2))
        return 0

    if args.command == "inspect-asset":
        print(json.dumps(read_encrypted_header(args.path), indent=2))
        return 0

    if args.command == "ui":
        require_licensed_client_ui(
            product_id=args.product,
            keyring_path=args.keyring,
            license_path=args.license,
            data_dir=args.data_dir,
            require_password=args.require_password,
            always_show_ui=True,
        )
        return 0

    if args.command == "run":
        extra_args = list(args.script_args)
        if extra_args and extra_args[0] == "--":
            extra_args = extra_args[1:]
        try:
            if args.ui or args.require_password:
                runtime = ShieldRuntime.for_app(
                    product_id=args.product,
                    keyring_path=args.keyring,
                    license_path=args.license,
                    data_dir=args.data_dir,
                    require_password=args.require_password,
                )
            else:
                runtime = ShieldRuntime(
                    product_id=args.product,
                    keyring_path=args.keyring,
                    license_path=args.license,
                    data_dir=args.data_dir,
                )
            runtime.run_encrypted_script(args.script, argv=extra_args)
            return 0
        except ShieldVerificationError as exc:
            print(f"[BLOCKED] {exc.code}: {exc.message}", file=sys.stderr)
            return 1

    if args.command == "hardware-id":
        print(get_hardware_fingerprint())
        return 0

    if args.command == "lock-folder":
        res = lock_production_folder(
            args.path,
            service_account=args.service_account,
            allow_admins=not args.no_admins,
            apply=args.apply,
            script_out_path=args.script_out,
        )
        print(json.dumps(res, indent=2))
        return 0

    if args.command == "check-native":
        print(json.dumps(check_native_build_capabilities(), indent=2))
        return 0

    if args.command == "build-native":
        res = build_native_shield_extensions(args.out, extra_python_files=args.extra)
        print(json.dumps(res, indent=2))
        return 0

    if args.command == "serve-yolo":
        server, token = start_yolo_inference_server(
            args.weights,
            product_id=args.product,
            host=args.host,
            port=args.port,
            api_token=args.api_token,
            keyring_path=args.keyring,
            data_dir=args.data_dir,
        )
        print(f"TFrenzy Secure Inference Server listening on http://{args.host}:{args.port}")
        print(f"Bearer Token: {token}")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            server.server_close()
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
