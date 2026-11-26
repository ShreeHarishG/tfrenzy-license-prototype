import base64, json, subprocess, tempfile, unittest
from pathlib import Path
from datetime import datetime, timezone, timedelta
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from client import verify

def b64u(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
class LicenseTests(unittest.TestCase):
  def setUp(self):
    self.tmp=tempfile.TemporaryDirectory(); self.d=Path(self.tmp.name)
    self.key=Ed25519PrivateKey.generate()
    (self.d/"pub.pem").write_bytes(self.key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo))
    self.payload={"schema":1,"product":"TFrenzy-AI","customer":"Acme","machine_id":"host-1",
      "issued_at":"2026-01-01T00:00:00Z","expires_at":(datetime.now(timezone.utc)+timedelta(days=2)).isoformat().replace("+00:00","Z"),"features":["inference"]}
    self.raw=json.dumps(self.payload,separators=(",",":")).encode()
    self.write(self.raw)
  def tearDown(self): self.tmp.cleanup()
  def write(self,raw):
    (self.d/"lic.json").write_text(json.dumps({"payload":b64u(raw),"signature":b64u(self.key.sign(raw))}))
  def test_valid(self): self.assertEqual(verify(self.d/"lic.json",self.d/"pub.pem","TFrenzy-AI","host-1","inference")["customer"],"Acme")
  def test_tamper(self):
    env=json.loads((self.d/"lic.json").read_text()); raw=bytearray(base64.urlsafe_b64decode(env["payload"]+"==")); raw[5]^=1
    env["payload"]=b64u(bytes(raw)); (self.d/"lic.json").write_text(json.dumps(env))
    with self.assertRaisesRegex(ValueError,"INVALID_SIGNATURE"): verify(self.d/"lic.json",self.d/"pub.pem","TFrenzy-AI","host-1")
  def test_wrong_machine(self):
    with self.assertRaisesRegex(ValueError,"WRONG_MACHINE"): verify(self.d/"lic.json",self.d/"pub.pem","TFrenzy-AI","host-2")
  def test_wrong_product(self):
    with self.assertRaisesRegex(ValueError,"WRONG_PRODUCT"): verify(self.d/"lic.json",self.d/"pub.pem","Other","host-1")
  def test_expired(self):
    self.payload["expires_at"]="2000-01-01T00:00:00Z"; raw=json.dumps(self.payload,separators=(",",":")).encode(); self.write(raw)
    with self.assertRaisesRegex(ValueError,"LICENSE_EXPIRED"): verify(self.d/"lic.json",self.d/"pub.pem","TFrenzy-AI","host-1")
  def test_missing_feature(self):
    with self.assertRaisesRegex(ValueError,"FEATURE_NOT_LICENSED"): verify(self.d/"lic.json",self.d/"pub.pem","TFrenzy-AI","host-1","admin")
if __name__=="__main__": unittest.main()
