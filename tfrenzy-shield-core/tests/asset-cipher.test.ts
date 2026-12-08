import { generateKeyPairSync, randomBytes } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  decryptAssetBuffer,
  decryptAssetFileToBuffer,
  encryptAssetBuffer,
  encryptAssetFile,
  ShieldClient,
  ShieldError,
} from "../src/index.js";

describe("TFENC1 chunked asset encryption & ShieldClient asset decryption", () => {
  const tempDirs: string[] = [];

  async function makeTempDir() {
    const dir = await mkdtemp(path.join(os.tmpdir(), "shield-asset-"));
    tempDirs.push(dir);
    return dir;
  }

  afterEach(async () => {
    await Promise.all(
      tempDirs.splice(0).map((d) => rm(d, { recursive: true, force: true })),
    );
  });

  it("encrypts and decrypts multi-chunk and empty buffers and rejects any tampering", () => {
    const masterKey = randomBytes(32).toString("base64url");
    const plaintext = randomBytes(10_500); // > 2 * 4096 chunks -> 3 chunks

    const { header, encrypted } = encryptAssetBuffer(plaintext, {
      productId: "tfrenzy-ocr",
      keyId: "ak-1",
      masterKeyB64Url: masterKey,
      originalName: "weights.safetensors",
      chunkSize: 4096,
    });

    expect(header.chunkCount).toBe(3);
    expect(header.assetType).toBe("safetensors");

    const decrypted = decryptAssetBuffer(encrypted, {
      assetKeys: { "ak-1": masterKey },
      expectedProductId: "tfrenzy-ocr",
    });
    expect(decrypted.plaintext.equals(plaintext)).toBe(true);

    // 1. Flip a byte inside chunk 0 ciphertext -> must fail
    const badCipher = Buffer.from(encrypted);
    const headerLen = badCipher.readUInt32BE(8);
    badCipher[12 + headerLen + 10] ^= 0xff;
    expect(() =>
      decryptAssetBuffer(badCipher, {
        assetKeys: { "ak-1": masterKey },
        expectedProductId: "tfrenzy-ocr",
      }),
    ).toThrowError(ShieldError);

    // 2. Truncate trailing byte -> must fail
    expect(() =>
      decryptAssetBuffer(encrypted.subarray(0, encrypted.byteLength - 1), {
        assetKeys: { "ak-1": masterKey },
        expectedProductId: "tfrenzy-ocr",
      }),
    ).toThrowError(ShieldError);

    // 3. Empty file (0 bytes) roundtrip
    const emptyRes = encryptAssetBuffer(Buffer.alloc(0), {
      productId: "tfrenzy-ocr",
      keyId: "ak-1",
      masterKeyB64Url: masterKey,
      originalName: "empty.bin",
    });
    const emptyDec = decryptAssetBuffer(emptyRes.encrypted, {
      assetKeys: { "ak-1": masterKey },
      expectedProductId: "tfrenzy-ocr",
    });
    expect(emptyDec.plaintext.byteLength).toBe(0);
  });

  it("encrypts and decrypts files via streaming file I/O", async () => {
    const dir = await makeTempDir();
    const src = path.join(dir, "sample.pt");
    const enc = path.join(dir, "sample.pt.tfenc");
    const data = randomBytes(15_000);
    await writeFile(src, data);

    const masterKey = randomBytes(32).toString("base64url");
    await encryptAssetFile(src, enc, {
      productId: "tfrenzy-ocr",
      keyId: "ak-2",
      masterKeyB64Url: masterKey,
      chunkSize: 4096,
    });

    const onDisk = await readFile(enc);
    expect(onDisk.includes(data.subarray(0, 64))).toBe(false);

    const dec = await decryptAssetFileToBuffer(enc, {
      assetKeys: { "ak-2": masterKey },
      expectedProductId: "tfrenzy-ocr",
    });
    expect(dec.header.assetType).toBe("pt");
    expect(dec.plaintext.equals(data)).toBe(true);
  });

  it("integrates assetKeys inside encrypted TFLIC2 tokens through ShieldClient", async () => {
    const {
      issueActivationToken,
    } = await import("../../issuer-cli/src/token-issuer.js");
    const dir = await makeTempDir();
    const { publicKey, privateKey } = generateKeyPairSync("ed25519", {
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });

    const client = new ShieldClient({
      productId: "tfrenzy-ocr",
      keyring: { "k-1": { publicKey, status: "active" } },
      installationDataDir: path.join(dir, "client-data"),
    });

    const reqCode = await client.createRequestCode("activate");
    const masterKey = randomBytes(32).toString("base64url");
    const { token } = issueActivationToken(reqCode, {
      keyId: "k-1",
      privateKeyPem: privateKey,
      expiresAt: new Date(Date.now() + 86400_000).toISOString(),
      assetKeys: { "ak-1": masterKey },
    });

    const act = await client.activateWithToken(token);
    expect(act.valid).toBe(true);

    const encPath = path.join(dir, "banner.png.tfenc");
    const imgBytes = Buffer.from("FAKE_PNG_BYTES_12345");
    await writeFile(path.join(dir, "banner.png"), imgBytes);
    await encryptAssetFile(path.join(dir, "banner.png"), encPath, {
      productId: "tfrenzy-ocr",
      keyId: "ak-1",
      masterKeyB64Url: masterKey,
    });

    const res = await client.decryptAssetFile(encPath);
    expect(res.header.assetType).toBe("image");
    expect(res.plaintext.equals(imgBytes)).toBe(true);
  });
});
