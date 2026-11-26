const fs = require("node:fs");
const crypto = require("node:crypto");

function fromB64u(s) { return Buffer.from(s, "base64url"); }
function verifyLicense(licensePath, publicKeyPath, product, machine, feature) {
  const env = JSON.parse(fs.readFileSync(licensePath, "utf8"));
  const raw = fromB64u(env.payload);
  const signature = fromB64u(env.signature);
  const key = crypto.createPublicKey(fs.readFileSync(publicKeyPath));
  if (!crypto.verify(null, raw, key, signature)) throw new Error("INVALID_SIGNATURE");
  const p = JSON.parse(raw.toString("utf8"));
  if (p.schema !== 1) throw new Error("UNSUPPORTED_SCHEMA");
  if (p.product !== product) throw new Error("WRONG_PRODUCT");
  if (p.machine_id !== machine) throw new Error("WRONG_MACHINE");
  if (Date.parse(p.expires_at) <= Date.now()) throw new Error("LICENSE_EXPIRED");
  if (feature && !p.features.includes(feature)) throw new Error("FEATURE_NOT_LICENSED");
  return p;
}
function main() {
  const args = process.argv.slice(2);
  if (args[0] !== "verify") { console.error("Usage: node client.js verify --license FILE --public-key PEM --product ID --machine ID [--feature NAME]"); process.exit(1); }
  const opts = {};
  for (let i=1;i<args.length;i+=2) opts[args[i].replace(/^--/,"")] = args[i+1];
  try {
    const p=verifyLicense(opts.license,opts["public-key"],opts.product,opts.machine,opts.feature);
    console.log("LICENSE_VALID");
    console.log(JSON.stringify({customer:p.customer,features:p.features,expires_at:p.expires_at},null,2));
  } catch(e) { console.error(e.message); process.exit(2); }
}
if (require.main === module) main();
module.exports = { verifyLicense };
