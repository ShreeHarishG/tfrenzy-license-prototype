import {
  createCipheriv,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  sign,
} from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import canonicalize from "canonicalize";
import { afterEach, describe, expect, it } from "vitest";
import { decodeRequestCode, ShieldClient } from "../src/index.js";

const X25519_SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");

function makeEdKeyPair() {
  return generateKeyPairSync("ed25519", {
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
}

function makeVendorToken(params: {
  type: "TFLIC2" | "TFRST2" | "TFKEY2";
  keyId: string;
  privPem: string;
  devicePubB64: string;
  installationId: string;
  payload: Record<string, unknown>;
}): string {
  const clientPub = createPublicKey({
    key: Buffer.concat([
      X25519_SPKI_PREFIX,
      Buffer.from(params.devicePubB64, "base64url"),
    ]),
    format: "der",
    type: "spki",
  });
  const eph = generateKeyPairSync("x25519");
  const ephPubB64 = eph.publicKey
    .export({ type: "spki", format: "der" })
    .subarray(-32)
    .toString("base64url");

  const secret = diffieHellman({ privateKey: eph.privateKey, publicKey: clientPub });
  const aesKey = Buffer.from(
    hkdfSync(
      "sha256",
      secret,
      Buffer.from("tfrenzy-shield-v2.2"),
      Buffer.from(`${params.type}:${params.keyId}:${params.installationId}`),
      32,
    ),
  );
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", aesKey, iv);
  cipher.setAAD(Buffer.from(`${params.type}|${params.keyId}|${ephPubB64}`));
  const ct = Buffer.concat([
    cipher.update(Buffer.from(canonicalize(params.payload)!, "utf8")),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();

  const header = {
    v: "2.2",
    type: params.type,
    keyId: params.keyId,
    ephemeralPublicKey: ephPubB64,
    iv: iv.toString("base64url"),
    ciphertext: ct.toString("base64url"),
    authTag: tag.toString("base64url"),
  };
  const signature = sign(
    null,
    Buffer.from(canonicalize(header)!, "utf8"),
    params.privPem,
  ).toString("base64url");
  return `${params.type}.${Buffer.from(canonicalize({ header, signature })!, "utf8").toString("base64url")}`;
}

describe("v0.22 Hikvision-Style Encrypted Tokens, Password Reset & Key Rotation", () => {
  const tempDirs: string[] = [];
  const k1 = makeEdKeyPair();
  const k2 = makeEdKeyPair();

  afterEach(async () => {
    await Promise.all(
      tempDirs.splice(0).map((d) => rm(d, { recursive: true, force: true })),
    );
  });

  it("activates offline via TFREQ1 -> TFLIC2 and blocks wrong-device decryption & tampering", async () => {
    const dirA = await mkdtemp(path.join(os.tmpdir(), "shield-v22-a-"));
    const dirB = await mkdtemp(path.join(os.tmpdir(), "shield-v22-b-"));
    tempDirs.push(dirA, dirB);

    const keyring = { "k-2026": k1.publicKey };
    const clientA = new ShieldClient({
      productId: "tfrenzy-cv-app",
      keyring,
      installationDataDir: dirA,
    });
    const clientB = new ShieldClient({
      productId: "tfrenzy-cv-app",
      keyring,
      installationDataDir: dirB,
    });

    const reqCode = await clientA.createRequestCode("activate");
    const req = decodeRequestCode(reqCode);

    const token = makeVendorToken({
      type: "TFLIC2",
      keyId: "k-2026",
      privPem: k1.privateKey,
      devicePubB64: req.devicePublicKey,
      installationId: req.installationId,
      payload: {
        schemaVersion: "2.2",
        keyId: "k-2026",
        productId: "tfrenzy-cv-app",
        installationId: req.installationId,
        challengeNonce: req.challengeNonce,
        issuedAt: new Date(Date.now() - 1000).toISOString(),
        expiresAt: new Date(Date.now() + 86400 * 1000).toISOString(),
      },
    });

    // Client A activates and persists token for future runs
    const actA = await clientA.activateWithToken(token);
    expect(actA.valid).toBe(true);
    expect((await clientA.verifyLicense()).valid).toBe(true);

    // Client B cannot decrypt Client A's token
    const actB = await clientB.activateWithToken(token);
    expect(actB.valid).toBe(false);
    expect(actB.code).toBe("DECRYPTION_FAILED");

    // Tampered token fails Ed25519 signature check before decryption
    const lastChar = token.endsWith("A") ? "B" : "A";
    const tampered = `${token.slice(0, -1)}${lastChar}`;
    const tamperedRes = await clientA.activateWithToken(tampered, { save: false });
    expect(tamperedRes.valid).toBe(false);
    expect(["INVALID_SIGNATURE", "INVALID_TOKEN_FORMAT"]).toContain(
      tamperedRes.code,
    );
  });

  it("resets admin password with single-use TFRST2 token and blocks replay", async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), "shield-v22-rst-"));
    tempDirs.push(dir);
    const keyring = { "k-2026": k1.publicKey };

    const client = new ShieldClient({
      productId: "tfrenzy-cv-app",
      keyring,
      installationDataDir: dir,
    });
    await client.setAdminPassword("oldPass123");
    expect(await client.verifyAdminPassword("oldPass123")).toBe(true);

    const reqCode = await client.createRequestCode("reset-password");
    const req = decodeRequestCode(reqCode);

    const resetToken = makeVendorToken({
      type: "TFRST2",
      keyId: "k-2026",
      privPem: k1.privateKey,
      devicePubB64: req.devicePublicKey,
      installationId: req.installationId,
      payload: {
        schemaVersion: "2.2",
        action: "reset-password",
        productId: "tfrenzy-cv-app",
        installationId: req.installationId,
        challengeNonce: req.challengeNonce,
        issuedAt: new Date(Date.now() - 1000).toISOString(),
        expiresAt: new Date(Date.now() + 30 * 60 * 1000).toISOString(),
      },
    });

    const reset1 = await client.resetPasswordWithToken(resetToken, "newPass999");
    expect(reset1.ok).toBe(true);
    expect(await client.verifyAdminPassword("newPass999")).toBe(true);
    expect(await client.verifyAdminPassword("oldPass123")).toBe(false);

    // Replaying the same reset token must fail!
    const replay = await client.resetPasswordWithToken(resetToken, "hacked000");
    expect(replay.ok).toBe(false);
    if (!replay.ok) {
      expect(replay.code).toBe("NONCE_UNKNOWN_OR_REUSED");
    }
  });

  it("updates local keyring.json via single-use TFKEY2 token", async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), "shield-v22-key-"));
    tempDirs.push(dir);
    const keyringPath = path.join(dir, "keyring.json");
    await writeFile(
      keyringPath,
      JSON.stringify({
        keys: { "k-2026": { publicKey: k1.publicKey, status: "active" } },
      }),
      "utf8",
    );

    const client = new ShieldClient({
      productId: "tfrenzy-cv-app",
      keyringPath,
      installationDataDir: dir,
    });
    const reqCode = await client.createRequestCode("rotate-key");
    const req = decodeRequestCode(reqCode);

    const keyToken = makeVendorToken({
      type: "TFKEY2",
      keyId: "k-2026",
      privPem: k1.privateKey,
      devicePubB64: req.devicePublicKey,
      installationId: req.installationId,
      payload: {
        schemaVersion: "2.2",
        action: "rotate-key",
        productId: "tfrenzy-cv-app",
        installationId: req.installationId,
        challengeNonce: req.challengeNonce,
        issuedAt: new Date(Date.now() - 1000).toISOString(),
        expiresAt: new Date(Date.now() + 86400 * 1000).toISOString(),
        updates: {
          "k-2027": { publicKey: k2.publicKey, status: "active" },
          "k-2026": { publicKey: k1.publicKey, status: "revoked" },
        },
      },
    });

    const updated = await client.updateKeyringWithToken(keyToken);
    expect(updated.ok).toBe(true);

    // Replaying key update fails
    const replay = await client.updateKeyringWithToken(keyToken);
    expect(replay.ok).toBe(false);
  });

  it("uses writable local keyring.json in dataDir without explicit keyringPath", async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), "shield-v22-local-kr-"));
    tempDirs.push(dir);
    await writeFile(
      path.join(dir, "keyring.json"),
      JSON.stringify({
        keys: { "k-2026": { publicKey: k1.publicKey, status: "active" } },
      }),
      "utf8",
    );

    const client = new ShieldClient({
      productId: "tfrenzy-cv-app",
      installationDataDir: dir,
    });
    const reqCode = await client.createRequestCode("activate");
    const req = decodeRequestCode(reqCode);

    const token = makeVendorToken({
      type: "TFLIC2",
      keyId: "k-2026",
      privPem: k1.privateKey,
      devicePubB64: req.devicePublicKey,
      installationId: req.installationId,
      payload: {
        schemaVersion: "2.2",
        keyId: "k-2026",
        productId: "tfrenzy-cv-app",
        installationId: req.installationId,
        challengeNonce: req.challengeNonce,
        issuedAt: new Date(Date.now() - 1000).toISOString(),
        expiresAt: new Date(Date.now() + 86400 * 1000).toISOString(),
      },
    });

    const act = await client.activateWithToken(token);
    expect(act.valid).toBe(true);
  });
});
