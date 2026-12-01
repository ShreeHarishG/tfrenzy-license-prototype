"""CLI for tfrenzy_shield Python verifier (v0.22)."""

import argparse
import json
import sys
from typing import List, Optional

from .device import get_or_create_installation_id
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
                    "details": res.details,
                },
                indent=2,
            )
        )
        return 0 if res.valid else 1

    return 1


if __name__ == "__main__":
    sys.exit(main())
