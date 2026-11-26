const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");
const {verifyLicense} = require("./client");

const d=fs.mkdtempSync(path.join(os.tmpdir(),"tflic-"));
try {
  const {privateKey,publicKey}=crypto.generateKeyPairSync("ed25519");
  fs.writeFileSync(path.join(d,"pub.pem"),publicKey.export({type:"spki",format:"pem"}));
  const payload={schema:1,product:"TFrenzy-AI",customer:"Acme",machine_id:"host-1",
    issued_at:"2026-01-01T00:00:00Z",expires_at:new Date(Date.now()+86400000).toISOString(),
    features:["inference"]};
  const raw=Buffer.from(JSON.stringify(payload));
  const license=()=>({payload:raw.toString("base64url"),signature:crypto.sign(null,raw,privateKey).toString("base64url")});
  const lp=path.join(d,"license.json"); fs.writeFileSync(lp,JSON.stringify(license()));
  const verify=(prod="TFrenzy-AI",mach="host-1",feat="inference")=>verifyLicense(lp,path.join(d,"pub.pem"),prod,mach,feat);
  assert.equal(verify().customer,"Acme");
  assert.throws(()=>verify("TFrenzy-AI","host-2"),/WRONG_MACHINE/);
  assert.throws(()=>verify("wrong","host-1"),/WRONG_PRODUCT/);
  assert.throws(()=>verify("TFrenzy-AI","host-1","admin"),/FEATURE_NOT_LICENSED/);
  const env=license(); env.payload=Buffer.from(JSON.stringify({...payload,customer:"Mallory"})).toString("base64url"); fs.writeFileSync(lp,JSON.stringify(env));
  assert.throws(()=>verify(),/INVALID_SIGNATURE/);
  payload.expires_at="2000-01-01T00:00:00Z"; const expired=Buffer.from(JSON.stringify(payload)); fs.writeFileSync(lp,JSON.stringify({payload:expired.toString("base64url"),signature:crypto.sign(null,expired,privateKey).toString("base64url")}));
  assert.throws(()=>verify(),/LICENSE_EXPIRED/);
  console.log("Node tests passed: valid, tamper, wrong machine/product, expiry, feature denial");
} finally { fs.rmSync(d,{recursive:true,force:true}); }
