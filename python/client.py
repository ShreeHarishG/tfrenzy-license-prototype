import argparse, base64, json, sys
from datetime import datetime, timezone
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature

def unb64u(s):
    return base64.urlsafe_b64decode(s + "="*((4-len(s)%4)%4))

def verify(license_path, public_key_path, product, machine, feature=None):
    envelope=json.loads(Path(license_path).read_text(encoding="utf-8"))
    raw=unb64u(envelope["payload"]); sig=unb64u(envelope["signature"])
    pub=serialization.load_pem_public_key(Path(public_key_path).read_bytes())
    try: pub.verify(sig,raw)
    except InvalidSignature: raise ValueError("INVALID_SIGNATURE: license payload/signature mismatch")
    p=json.loads(raw)
    if p.get("schema") != 1: raise ValueError("UNSUPPORTED_SCHEMA")
    if p.get("product") != product: raise ValueError("WRONG_PRODUCT")
    if p.get("machine_id") != machine: raise ValueError("WRONG_MACHINE")
    now=datetime.now(timezone.utc)
    expiry=datetime.fromisoformat(p["expires_at"].replace("Z","+00:00"))
    if expiry <= now: raise ValueError("LICENSE_EXPIRED")
    if feature and feature not in p.get("features",[]): raise ValueError("FEATURE_NOT_LICENSED")
    return p

def main():
    ap=argparse.ArgumentParser(); sp=ap.add_subparsers(dest="cmd",required=True)
    v=sp.add_parser("verify")
    for n in ("license","public-key","product","machine"): v.add_argument("--"+n,required=True)
    v.add_argument("--feature")
    a=ap.parse_args()
    try:
        p=verify(a.license,a.public_key,a.product,a.machine,a.feature)
        print("LICENSE_VALID"); print(json.dumps({"customer":p["customer"],"features":p["features"],"expires_at":p["expires_at"]},indent=2))
    except Exception as e:
        print(str(e),file=sys.stderr); sys.exit(2)
if __name__=="__main__": main()
