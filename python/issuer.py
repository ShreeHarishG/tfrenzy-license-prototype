import argparse, base64, json, os
from datetime import datetime, timezone
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")

def keygen(out):
    p=Path(out); p.mkdir(parents=True,exist_ok=True)
    private=Ed25519PrivateKey.generate()
    (p/"private.pem").write_bytes(private.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    (p/"public.pem").write_bytes(private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    os.chmod(p/"private.pem",0o600)
    print(f"Keys created in {p}. KEEP private.pem secret; ship only public.pem.")

def issue(args):
    private=serialization.load_pem_private_key(Path(args.private_key).read_bytes(),password=None)
    exp=datetime.fromisoformat(args.expires.replace("Z","+00:00"))
    if exp.tzinfo is None: raise SystemExit("expiry must include timezone, e.g. Z")
    payload={
      "schema":1,"product":args.product,"customer":args.customer,
      "machine_id":args.machine,"issued_at":datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00","Z"),
      "expires_at":exp.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00","Z"),
      "features":sorted(set(args.features))
    }
    raw=json.dumps(payload,separators=(",",":"),ensure_ascii=False).encode()
    envelope={"payload":b64u(raw),"signature":b64u(private.sign(raw))}
    Path(args.out).write_text(json.dumps(envelope,indent=2)+"\n",encoding="utf-8")
    print(f"Issued {args.out} for {args.customer} / {args.machine}")

def main():
    p=argparse.ArgumentParser(); sub=p.add_subparsers(dest="cmd",required=True)
    k=sub.add_parser("keygen"); k.add_argument("--out",default="issuer-keys"); k.set_defaults(fn=lambda a:keygen(a.out))
    i=sub.add_parser("issue")
    for flag in ("private-key","out","product","customer","machine","expires"):
        i.add_argument("--"+flag,required=True)
    i.add_argument("--features",nargs="+",required=True); i.set_defaults(fn=issue)
    a=p.parse_args(); a.fn(a)
if __name__=="__main__": main()
