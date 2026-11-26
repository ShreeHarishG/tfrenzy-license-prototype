"""CLI for tfrenzy_shield Python verifier."""

import argparse
import json
import sys
from typing import List, Optional

from .device import get_or_create_installation_id
from .verifier import verify_license_file


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="tfrenzy_shield",
        description="TFrenzy Shield v2.0 Python offline license verifier",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    id_cmd = sub.add_parser("device-id", help="Show or create local installation ID")
    id_cmd.add_argument("--product", default="default-app")
    id_cmd.add_argument("--data-dir")

    ver_cmd = sub.add_parser("verify", help="Verify a signed license.json file")
    ver_cmd.add_argument("--license", required=True)
    ver_cmd.add_argument("--keyring", required=True)
    ver_cmd.add_argument("--product", required=True)
    ver_cmd.add_argument("--installation")
    ver_cmd.add_argument("--data-dir")
    ver_cmd.add_argument("--features", default="")

    args = parser.parse_args(argv)

    if args.command == "device-id":
        inst = get_or_create_installation_id(
            product_id=args.product,
            data_dir=args.data_dir,
        )
        print(inst)
        return 0

    if args.command == "verify":
        features = [f.strip() for f in args.features.split(",") if f.strip()]
        res = verify_license_file(
            args.license,
            keyring_path=args.keyring,
            expected_product_id=args.product,
            expected_installation_id=args.installation,
            required_features=features,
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
