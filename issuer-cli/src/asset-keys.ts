import {
  createCipheriv,
  createHash,
  hkdfSync,
  randomBytes,
} from "node:crypto";
import {
  access,
  copyFile,
  mkdir,
  open,
  readdir,
  readFile,
  stat,
  unlink,
  writeFile,
} from "node:fs/promises";
import path from "node:path";
import canonicalize from "canonicalize";
import { z } from "zod";

const TFENC_MAGIC = Buffer.from("TFENC001", "ascii");
const TFENC_ALG = "aes-256-gcm-chunked" as const;
const TFENC_DEFAULT_CHUNK_SIZE = 4 * 1024 * 1024;
const TFENC_SUFFIX = ".tfenc";
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;

const PT_EXTS = new Set([".pt", ".pth", ".bin", ".ckpt"]);
const PICKLE_EXTS = new Set([".pkl", ".pickle"]);
const IMAGE_EXTS = new Set([
  ".png",
  ".jpg",
  ".jpeg",
  ".webp",
  ".bmp",
  ".tif",
  ".tiff",
  ".gif",
]);

export type AssetType = "pt" | "safetensors" | "pickle" | "image" | "raw";

export interface ProductAssetKeyEntry {
  keyB64Url: string;
  createdAt: string;
}

export interface ProductAssetKeyRecord {
  activeKeyId: string;
  keys: Record<string, ProductAssetKeyEntry>;
}

export interface AssetKeyStoreDocument {
  products: Record<string, ProductAssetKeyRecord>;
}

const AssetKeyStoreSchema = z.object({
  products: z.record(
    z.string().min(1),
    z.object({
      activeKeyId: z.string().min(1),
      keys: z.record(
        z.string().min(1),
        z.object({
          keyB64Url: z.string().min(1),
          createdAt: z.string().min(1),
        }),
      ),
    }),
  ),
});

async function fileExists(p: string): Promise<boolean> {
  try {
    await access(p);
    return true;
  } catch {
    return false;
  }
}

export function inferAssetType(filePath: string): AssetType {
  const lower = filePath.toLowerCase().endsWith(TFENC_SUFFIX)
    ? filePath.slice(0, -TFENC_SUFFIX.length)
    : filePath;
  const ext = path.extname(lower).toLowerCase();
  if (ext === ".safetensors") return "safetensors";
  if (PT_EXTS.has(ext)) return "pt";
  if (PICKLE_EXTS.has(ext)) return "pickle";
  if (IMAGE_EXTS.has(ext)) return "image";
  return "raw";
}

function decodeKey32(b64u: string, keyId: string): Buffer {
  if (!BASE64URL_RE.test(b64u)) {
    throw new Error(`Invalid base64url asset key for "${keyId}".`);
  }
  const raw = Buffer.from(b64u, "base64url");
  if (raw.toString("base64url") !== b64u || raw.byteLength !== 32) {
    throw new Error(`Asset key "${keyId}" must be 32 bytes base64url.`);
  }
  return raw;
}

export async function readOrInitAssetKeyStore(
  storePath: string,
): Promise<AssetKeyStoreDocument> {
  const resolved = path.resolve(storePath);
  if (!(await fileExists(resolved))) {
    return { products: {} };
  }
  const parsed = JSON.parse(await readFile(resolved, "utf8")) as unknown;
  return AssetKeyStoreSchema.parse(parsed);
}

async function writeAssetKeyStore(
  storePath: string,
  doc: AssetKeyStoreDocument,
): Promise<string> {
  const resolved = path.resolve(storePath);
  await mkdir(path.dirname(resolved), { recursive: true, mode: 0o700 });
  await writeFile(resolved, `${JSON.stringify(doc, null, 2)}\n`, {
    encoding: "utf8",
    mode: 0o600,
  });
  return resolved;
}

/**
 * Gets or generates the active 256-bit asset master key for a product on the vendor PC.
 */
export async function ensureProductAssetKey(
  productIdInput: string,
  storePath: string,
  requestedKeyId?: string,
): Promise<{
  productId: string;
  keyId: string;
  keyB64Url: string;
  created: boolean;
  storePath: string;
}> {
  const productId = productIdInput.trim();
  if (!productId) {
    throw new Error("productId is required.");
  }

  const doc = await readOrInitAssetKeyStore(storePath);
  let record = doc.products[productId];
  let created = false;

  if (!record) {
    const keyId = requestedKeyId?.trim() || "ak-1";
    const keyB64Url = randomBytes(32).toString("base64url");
    record = {
      activeKeyId: keyId,
      keys: {
        [keyId]: {
          keyB64Url,
          createdAt: new Date().toISOString(),
        },
      },
    };
    doc.products[productId] = record;
    created = true;
    const saved = await writeAssetKeyStore(storePath, doc);
    return { productId, keyId, keyB64Url, created, storePath: saved };
  }

  const targetKeyId = requestedKeyId?.trim() || record.activeKeyId;
  let entry = record.keys[targetKeyId];
  if (!entry) {
    entry = {
      keyB64Url: randomBytes(32).toString("base64url"),
      createdAt: new Date().toISOString(),
    };
    record.keys[targetKeyId] = entry;
    record.activeKeyId = targetKeyId;
    created = true;
    const saved = await writeAssetKeyStore(storePath, doc);
    return {
      productId,
      keyId: targetKeyId,
      keyB64Url: entry.keyB64Url,
      created,
      storePath: saved,
    };
  }

  return {
    productId,
    keyId: targetKeyId,
    keyB64Url: entry.keyB64Url,
    created: false,
    storePath: path.resolve(storePath),
  };
}

/**
 * Creates a rotated active asset key for `productId` while keeping previous keys available.
 */
export async function rotateProductAssetKey(
  productIdInput: string,
  storePath: string,
  newKeyIdInput?: string,
): Promise<{
  productId: string;
  keyId: string;
  keyB64Url: string;
  storePath: string;
}> {
  const productId = productIdInput.trim();
  const doc = await readOrInitAssetKeyStore(storePath);
  const existing = doc.products[productId];
  const nextIndex = existing ? Object.keys(existing.keys).length + 1 : 1;
  const keyId = newKeyIdInput?.trim() || `ak-${nextIndex}`;
  const keyB64Url = randomBytes(32).toString("base64url");

  if (!existing) {
    doc.products[productId] = {
      activeKeyId: keyId,
      keys: {
        [keyId]: { keyB64Url, createdAt: new Date().toISOString() },
      },
    };
  } else {
    existing.keys[keyId] = { keyB64Url, createdAt: new Date().toISOString() };
    existing.activeKeyId = keyId;
  }

  const saved = await writeAssetKeyStore(storePath, doc);
  return { productId, keyId, keyB64Url, storePath: saved };
}

export async function getProductAssetKeysMap(
  productIdInput: string,
  storePath: string,
): Promise<Record<string, string> | undefined> {
  const productId = productIdInput.trim();
  const doc = await readOrInitAssetKeyStore(storePath);
  const record = doc.products[productId];
  if (!record) return undefined;
  const map: Record<string, string> = {};
  for (const [kId, entry] of Object.entries(record.keys)) {
    map[kId] = entry.keyB64Url;
  }
  return Object.keys(map).length > 0 ? map : undefined;
}

export async function deleteProductAssetKeys(
  productIdInput: string,
  storePath: string,
): Promise<boolean> {
  const productId = productIdInput.trim();
  if (!productId) {
    throw new Error("productId is required.");
  }
  const doc = await readOrInitAssetKeyStore(storePath);
  if (!doc.products[productId]) {
    return false;
  }
  delete doc.products[productId];
  await writeAssetKeyStore(storePath, doc);
  return true;
}

export async function listAssetKeySummaries(storePath: string): Promise<
  Array<{
    productId: string;
    activeKeyId: string;
    keyIds: string[];
    activeKeyB64Url: string;
    createdAt: string;
  }>
> {
  const doc = await readOrInitAssetKeyStore(storePath);
  return Object.entries(doc.products).map(([productId, rec]) => {
    const active = rec.keys[rec.activeKeyId];
    return {
      productId,
      activeKeyId: rec.activeKeyId,
      keyIds: Object.keys(rec.keys),
      activeKeyB64Url: active?.keyB64Url ?? "",
      createdAt: active?.createdAt ?? "",
    };
  });
}

export async function encryptSingleAssetFile(
  inputPath: string,
  outputPath: string,
  options: {
    productId: string;
    keyId: string;
    masterKeyB64Url: string;
    chunkSize?: number;
  },
): Promise<{
  inputPath: string;
  outputPath: string;
  assetType: AssetType;
  plaintextSize: number;
  encryptedSize: number;
  chunkCount: number;
}> {
  const chunkSize = options.chunkSize ?? TFENC_DEFAULT_CHUNK_SIZE;
  const resolvedIn = path.resolve(inputPath);
  const resolvedOut = path.resolve(outputPath);
  const inStat = await stat(resolvedIn);
  const plaintextSize = inStat.size;
  const chunkCount =
    plaintextSize === 0 ? 1 : Math.ceil(plaintextSize / chunkSize);

  const fileSalt = randomBytes(16);
  const noncePrefix = randomBytes(7);
  const originalName = path.basename(resolvedIn);
  const assetType = inferAssetType(resolvedIn);

  const header = {
    v: 1,
    alg: TFENC_ALG,
    productId: options.productId.trim(),
    keyId: options.keyId.trim(),
    assetType,
    originalName,
    chunkSize,
    plaintextSize,
    chunkCount,
    fileSalt: fileSalt.toString("base64url"),
    noncePrefix: noncePrefix.toString("base64url"),
  };

  const headerJson = canonicalize(header);
  if (typeof headerJson !== "string") {
    throw new Error("Failed to canonicalize TFENC header.");
  }
  const headerBytes = Buffer.from(headerJson, "utf8");
  const headerLenBuf = Buffer.allocUnsafe(4);
  headerLenBuf.writeUInt32BE(headerBytes.byteLength, 0);
  const headerDigest = createHash("sha256").update(headerBytes).digest();

  const masterKey = decodeKey32(options.masterKeyB64Url, header.keyId);
  const info = Buffer.from(
    `tfenc1|${header.productId}|${header.keyId}|${header.originalName}`,
    "utf8",
  );
  const dek = Buffer.from(hkdfSync("sha256", masterKey, fileSalt, info, 32));

  await mkdir(path.dirname(resolvedOut), { recursive: true });
  const inFh = await open(resolvedIn, "r");
  const outFh = await open(resolvedOut, "w", 0o644);
  const readBuf = Buffer.allocUnsafe(chunkSize);

  try {
    await outFh.write(TFENC_MAGIC);
    await outFh.write(headerLenBuf);
    await outFh.write(headerBytes);

    if (plaintextSize === 0) {
      const nonce = Buffer.allocUnsafe(12);
      noncePrefix.copy(nonce, 0);
      nonce.writeUInt32BE(0, 7);
      nonce.writeUInt8(1, 11);

      const aad = Buffer.allocUnsafe(37);
      headerDigest.copy(aad, 0);
      aad.writeUInt32BE(0, 32);
      aad.writeUInt8(1, 36);

      const cipher = createCipheriv("aes-256-gcm", dek, nonce);
      cipher.setAAD(aad);
      cipher.final();
      await outFh.write(cipher.getAuthTag());
    } else {
      let offset = 0;
      for (let i = 0; i < chunkCount; i++) {
        const toRead = Math.min(chunkSize, plaintextSize - offset);
        let filled = 0;
        while (filled < toRead) {
          const { bytesRead } = await inFh.read(
            readBuf,
            filled,
            toRead - filled,
            offset + filled,
          );
          if (bytesRead <= 0) {
            throw new Error(`Unexpected EOF while reading ${resolvedIn}`);
          }
          filled += bytesRead;
        }

        const isFinal = i === chunkCount - 1 ? 1 : 0;
        const nonce = Buffer.allocUnsafe(12);
        noncePrefix.copy(nonce, 0);
        nonce.writeUInt32BE(i, 7);
        nonce.writeUInt8(isFinal, 11);

        const aad = Buffer.allocUnsafe(37);
        headerDigest.copy(aad, 0);
        aad.writeUInt32BE(i, 32);
        aad.writeUInt8(isFinal, 36);

        const cipher = createCipheriv("aes-256-gcm", dek, nonce);
        cipher.setAAD(aad);
        const ct = cipher.update(readBuf.subarray(0, toRead));
        const fin = cipher.final();
        const tag = cipher.getAuthTag();
        if (ct.byteLength > 0) await outFh.write(ct);
        if (fin.byteLength > 0) await outFh.write(fin);
        await outFh.write(tag);
        offset += toRead;
      }
    }

    const outStat = await outFh.stat();
    return {
      inputPath: resolvedIn,
      outputPath: resolvedOut,
      assetType,
      plaintextSize,
      encryptedSize: outStat.size,
      chunkCount,
    };
  } finally {
    masterKey.fill(0);
    dek.fill(0);
    readBuf.fill(0);
    await inFh.close();
    await outFh.close();
  }
}

const SKIP_DIRS = new Set([
  "__pycache__",
  ".git",
  "node_modules",
  ".venv",
  "venv",
  "tfrenzy_shield",
]);

const SKIP_CODE_EXTS = new Set([
  ".py",
  ".pyw",
  ".pyc",
  ".pyd",
  ".ts",
  ".tsx",
  ".js",
  ".mjs",
  ".cjs",
  ".cmd",
  ".bat",
  ".ps1",
  ".sh",
  ".md",
  ".lock",
]);

async function collectFilesRecursively(
  dirPath: string,
  skipSourceCode: boolean,
): Promise<string[]> {
  const results: string[] = [];
  const entries = await readdir(dirPath, { withFileTypes: true });
  for (const entry of entries) {
    if (SKIP_DIRS.has(entry.name)) continue;
    const full = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      results.push(...(await collectFilesRecursively(full, skipSourceCode)));
    } else if (entry.isFile()) {
      const lower = entry.name.toLowerCase();
      if (lower.endsWith(TFENC_SUFFIX) || lower.endsWith(".pyc")) continue;
      if (skipSourceCode && SKIP_CODE_EXTS.has(path.extname(lower))) continue;
      results.push(full);
    }
  }
  return results;
}

/**
 * Copies the clean Python `tfrenzy_shield` runtime folder (excluding __pycache__/tests)
 * and the latest public keyring.json into `targetFolder/tfrenzy_shield`.
 */
export async function copyPythonSdkToFolder(params: {
  sourceSdkDir: string;
  targetFolder: string;
  keyringPath?: string;
}): Promise<{ targetSdkDir: string; copiedFiles: string[] }> {
  const srcDir = path.resolve(params.sourceSdkDir);
  const dstDir = path.join(path.resolve(params.targetFolder), "tfrenzy_shield");
  const entries = await readdir(srcDir, { withFileTypes: true });
  await mkdir(dstDir, { recursive: true });

  const copiedFiles: string[] = [];
  for (const entry of entries) {
    if (!entry.isFile()) continue;
    if (
      entry.name.endsWith(".py") ||
      entry.name === "requirements.txt" ||
      entry.name === "README.md" ||
      entry.name === "keyring.json"
    ) {
      const dstFile = path.join(dstDir, entry.name);
      await copyFile(path.join(srcDir, entry.name), dstFile);
      copiedFiles.push(dstFile);
    }
  }

  if (params.keyringPath && (await fileExists(path.resolve(params.keyringPath)))) {
    const krDst = path.join(dstDir, "keyring.json");
    await copyFile(path.resolve(params.keyringPath), krDst);
    if (!copiedFiles.includes(krDst)) {
      copiedFiles.push(krDst);
    }
  }

  return { targetSdkDir: dstDir, copiedFiles };
}

/**
 * Encrypts a single file or recursively encrypts all non-.tfenc files in a folder.
 */
export async function encryptAssetsWithStore(params: {
  inputPath: string;
  outputPath?: string;
  productId: string;
  storePath: string;
  keyId?: string;
  deleteSource?: boolean;
  skipSourceCode?: boolean;
}): Promise<{
  productId: string;
  keyId: string;
  count: number;
  targetFolder: string;
  files: Array<{
    inputPath: string;
    outputPath: string;
    assetType: AssetType;
    plaintextSize: number;
    encryptedSize: number;
    deletedSource: boolean;
  }>;
}> {
  const ensured = await ensureProductAssetKey(
    params.productId,
    params.storePath,
    params.keyId,
  );
  const resolvedIn = path.resolve(params.inputPath);
  const inStat = await stat(resolvedIn);

  const filesToEncrypt = inStat.isDirectory()
    ? await collectFilesRecursively(resolvedIn, params.skipSourceCode ?? false)
    : [resolvedIn];

  if (filesToEncrypt.length === 0) {
    throw new Error(`No unencrypted files found under ${resolvedIn}`);
  }

  const outBase = params.outputPath ? path.resolve(params.outputPath) : undefined;
  const targetFolder = outBase
    ? inStat.isDirectory()
      ? outBase
      : path.dirname(outBase)
    : inStat.isDirectory()
      ? resolvedIn
      : path.dirname(resolvedIn);

  const encryptedResults: Array<{
    inputPath: string;
    outputPath: string;
    assetType: AssetType;
    plaintextSize: number;
    encryptedSize: number;
    deletedSource: boolean;
  }> = [];

  for (const srcFile of filesToEncrypt) {
    let dstFile: string;
    if (outBase && !inStat.isDirectory()) {
      dstFile = outBase.toLowerCase().endsWith(TFENC_SUFFIX)
        ? outBase
        : `${outBase}${TFENC_SUFFIX}`;
    } else if (outBase && inStat.isDirectory()) {
      const rel = path.relative(resolvedIn, srcFile);
      dstFile = path.join(outBase, `${rel}${TFENC_SUFFIX}`);
    } else {
      dstFile = `${srcFile}${TFENC_SUFFIX}`;
    }

    const r = await encryptSingleAssetFile(srcFile, dstFile, {
      productId: ensured.productId,
      keyId: ensured.keyId,
      masterKeyB64Url: ensured.keyB64Url,
    });
    let deletedSource = false;
    if (params.deleteSource && path.resolve(dstFile) !== path.resolve(srcFile)) {
      await unlink(srcFile);
      deletedSource = true;
    }
    encryptedResults.push({
      inputPath: r.inputPath,
      outputPath: r.outputPath,
      assetType: r.assetType,
      plaintextSize: r.plaintextSize,
      encryptedSize: r.encryptedSize,
      deletedSource,
    });
  }

  return {
    productId: ensured.productId,
    keyId: ensured.keyId,
    count: encryptedResults.length,
    targetFolder,
    files: encryptedResults,
  };
}
