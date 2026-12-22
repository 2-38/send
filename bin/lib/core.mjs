import { createHash } from "node:crypto";
import {
  accessSync,
  closeSync,
  existsSync,
  fchmodSync,
  constants as fsConstants,
  fstatSync,
  ftruncateSync,
  lstatSync,
  mkdirSync,
  openSync,
  realpathSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { basename, isAbsolute, join, relative, resolve, sep } from "node:path";

export const DEFAULT_ORIGIN = "https://send.2-38.com";
export const CHUNK_BYTES = 4_194_304;
export const ENVELOPE_OVERHEAD = 28;
export const MAX_PLAIN_BYTES = 10_000_000_000;
export const MAX_BUFFERED_BYTES = 100_000_000;
export const MAX_MANIFEST_BYTES = 8_192;
export const TTL_OPTIONS = [3_600, 86_400, 604_800];
export const PBKDF2_DEFAULT_ITERATIONS = 600_000;
export const PBKDF2_MIN_ITERATIONS = 100_000;
export const PBKDF2_MAX_ITERATIONS = 2_000_000;

const utf8 = new TextEncoder();

export function encodeBase64Url(bytes) {
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("base64url");
}

export function decodeBase64Url(value, expectedBytes) {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/.test(value) || value.length % 4 === 1) {
    throw new Error("Invalid base64url encoding.");
  }
  const buf = Buffer.from(value, "base64url");
  const bytes = new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  if (
    (expectedBytes !== undefined && bytes.length !== expectedBytes) ||
    encodeBase64Url(bytes) !== value
  ) {
    throw new Error("Invalid base64url encoding.");
  }
  return new Uint8Array(bytes);
}

export function redactSecrets(input) {
  return String(input)
    .replace(/#[rma]=[A-Za-z0-9_.-]+/g, "#<redacted>")
    .replace(/Bearer\s+[A-Za-z0-9_-]{20,}/gi, "Bearer <redacted>");
}

export function safeDownloadName(name) {
  const sanitized = Array.from(String(name ?? ""), (character) => {
    const code = character.codePointAt(0) ?? 0;
    return code < 32 || code === 127 || character === "/" || character === "\\" ? "_" : character;
  })
    .join("")
    .slice(0, 240)
    .replace(/[\uD800-\uDBFF]+$/, "");
  // Strip any leading dots or double-dot sequences that could confuse paths or create hidden files unexpectedly.
  const cleaned = sanitized.replace(/\.\.+/g, "_");
  if (!cleaned || cleaned === "." || cleaned === ".." || cleaned.startsWith(".")) {
    return "download";
  }
  return cleaned;
}

function tryLstatSync(targetPath) {
  try {
    return lstatSync(targetPath);
  } catch (err) {
    if (err && typeof err === "object" && "code" in err && err.code === "ENOENT") {
      return null;
    }
    throw err;
  }
}

function assertPathInsideDir(realDir, candidatePath) {
  const rel = relative(realDir, candidatePath);
  if (!rel || rel.startsWith("..") || isAbsolute(rel) || rel.includes(sep)) {
    throw new Error("outputDir の外への書き込みは拒否しました。");
  }
}

function buildCandidateName(safeName, counter) {
  if (counter === 0) return safeName;
  const dot = safeName.lastIndexOf(".");
  return dot > 0
    ? `${safeName.slice(0, dot)}-${counter}${safeName.slice(dot)}`
    : `${safeName}-${counter}`;
}

function validateDirCandidateBeforeClaim(realDir, rawName) {
  try {
    accessSync(realDir, fsConstants.W_OK);
  } catch {
    throw new Error("outputDir に書き込み権限がありません（転送は消費されていません）。");
  }
  const safeName = safeDownloadName(basename(String(rawName ?? "").replace(/\\/g, "/")));
  for (let counter = 0; ; counter++) {
    const nextName = buildCandidateName(safeName, counter);
    const candidate = resolve(realDir, nextName);
    assertPathInsideDir(realDir, candidate);
    let existing;
    try {
      existing = tryLstatSync(candidate);
    } catch (err) {
      if (err && typeof err === "object" && "code" in err && err.code === "ENAMETOOLONG") {
        const localized = new Error(
          "ファイル名が長すぎるため保存できません（転送は消費されていません）。",
        );
        localized.code = "ENAMETOOLONG";
        throw localized;
      }
      throw err;
    }
    if (existing === null) {
      return { counter, path: candidate, safeName: nextName };
    }
  }
}

export function safeOutputPath(outputDir, rawName) {
  const resolvedDir = resolve(outputDir);
  mkdirSync(resolvedDir, { recursive: true });
  const realDir = realpathSync(resolvedDir);
  const safeName = safeDownloadName(basename(String(rawName ?? "").replace(/\\/g, "/")));
  let candidate = join(realDir, safeName);
  let counter = 1;
  while (tryLstatSync(candidate) !== null) {
    candidate = join(realDir, buildCandidateName(safeName, counter));
    counter++;
  }
  const normalized = resolve(candidate);
  assertPathInsideDir(realDir, normalized);
  return { path: normalized, safeName };
}

function writeFileSecureInDir(realDir, rawName, data, startCounter = 0) {
  if (realpathSync(realDir) !== realDir || !statSync(realDir).isDirectory()) {
    throw new Error("保存先ディレクトリが変更されたため書き込みを拒否しました。");
  }
  const safeName = safeDownloadName(basename(String(rawName ?? "").replace(/\\/g, "/")));
  const flags =
    fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | (fsConstants.O_NOFOLLOW ?? 0);

  for (let counter = startCounter; ; counter++) {
    const nextName = buildCandidateName(safeName, counter);
    const candidate = resolve(realDir, nextName);
    assertPathInsideDir(realDir, candidate);
    let fd;
    try {
      fd = openSync(candidate, flags, 0o600);
    } catch (err) {
      if (err && typeof err === "object" && "code" in err && err.code === "EEXIST") {
        continue;
      }
      if (err && typeof err === "object" && "code" in err && err.code === "ENAMETOOLONG") {
        const localized = new Error("ファイル名が長すぎるため保存できません。");
        localized.code = "ENAMETOOLONG";
        throw localized;
      }
      throw err;
    }
    try {
      if (process.platform !== "win32") {
        fchmodSync(fd, 0o600);
      }
      writeFileSync(fd, data);
    } catch (err) {
      try {
        closeSync(fd);
      } catch {
        // ignore close error on failure path
      }
      try {
        unlinkSync(candidate);
      } catch {
        // Best-effort cleanup of partially created file
      }
      throw err;
    }
    closeSync(fd);
    const writtenReal = realpathSync(candidate);
    const writtenRel = relative(realDir, writtenReal);
    if (!writtenRel || writtenRel.startsWith("..") || isAbsolute(writtenRel)) {
      try {
        unlinkSync(candidate);
      } catch {
        // Best-effort cleanup on symlink escape
      }
      throw new Error("outputDir の外への書き込みは拒否しました。");
    }
    return { path: writtenReal, safeName: nextName };
  }
}

export function parseLink(input, expectedKind) {
  let url;
  try {
    url = new URL(input.trim());
  } catch {
    throw new Error("Invalid share link format.");
  }
  if (
    !["https:", "http:"].includes(url.protocol) ||
    url.username ||
    url.password ||
    url.search ||
    url.pathname !== "/" ||
    input.trim() !== `${url.origin}/${url.hash}`
  ) {
    throw new Error("Invalid share link format.");
  }
  const match = /^#([rma])=(.+)$/.exec(url.hash);
  if (!match) throw new Error("Invalid share link fragment.");
  const kind = match[1];
  if (expectedKind && kind !== expectedKind) {
    throw new Error(`Expected #${expectedKind}= link.`);
  }
  const parts = match[2].split(".");
  const validLen = kind === "r" ? [3] : kind === "m" ? [2] : [3, 4];
  if (!validLen.includes(parts.length)) throw new Error("Invalid share link parts.");
  decodeBase64Url(parts[0], 16);
  for (const part of parts.slice(1)) decodeBase64Url(part, 32);

  if (kind === "r") {
    return { kind, origin: url.origin, id: parts[0], readToken: parts[1], key: parts[2] };
  }
  if (kind === "m") {
    return { kind, origin: url.origin, id: parts[0], manageToken: parts[1] };
  }
  return {
    kind,
    origin: url.origin,
    id: parts[0],
    approvalToken: parts[1],
    key: parts[2],
    ...(parts[3] ? { readToken: parts[3] } : {}),
  };
}

export function buildReadUrl(origin, { id, readToken, key }) {
  return `${new URL(origin).origin}/#r=${id}.${readToken}.${key}`;
}
export function buildManageUrl(origin, { id, manageToken }) {
  return `${new URL(origin).origin}/#m=${id}.${manageToken}`;
}
export function buildApprovalUrl(origin, { id, approvalToken, key, readToken }) {
  return readToken
    ? `${new URL(origin).origin}/#a=${id}.${approvalToken}.${key}.${readToken}`
    : `${new URL(origin).origin}/#a=${id}.${approvalToken}.${key}`;
}

export function generateSecrets() {
  const rand = (n) => encodeBase64Url(crypto.getRandomValues(new Uint8Array(n)));
  return {
    id: rand(16),
    key: rand(32),
    readToken: rand(32),
    manageToken: rand(32),
    approvalToken: rand(32),
  };
}

export function generatePassphraseSalt() {
  return encodeBase64Url(crypto.getRandomValues(new Uint8Array(16)));
}

export async function sha256Base64Url(data) {
  return encodeBase64Url(
    new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array(data))),
  );
}

export async function hashSecret(secret) {
  return sha256Base64Url(decodeBase64Url(secret, 32));
}

export async function deriveKeysV1(key, id) {
  const root = await crypto.subtle.importKey("raw", decodeBase64Url(key, 32), "HKDF", false, [
    "deriveKey",
  ]);
  const derive = (context) =>
    crypto.subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: utf8.encode(id),
        info: utf8.encode(`send/v1/${context}`),
      },
      root,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
  const [manifest, chunk] = await Promise.all([derive("manifest"), derive("chunk")]);
  return { manifest, chunk };
}

export async function deriveKeysV2(key, id, passphraseOptions) {
  const rootBytes = decodeBase64Url(key, 32);
  let ikm = rootBytes;
  let suffix = "";
  if (passphraseOptions) {
    const { passphrase, salt, iterations = PBKDF2_DEFAULT_ITERATIONS } = passphraseOptions;
    if (
      typeof passphrase !== "string" ||
      passphrase.length === 0 ||
      passphrase.length > 1024 ||
      !Number.isSafeInteger(iterations) ||
      iterations < PBKDF2_MIN_ITERATIONS ||
      iterations > PBKDF2_MAX_ITERATIONS
    ) {
      throw new Error("Invalid passphrase or iteration count.");
    }
    const saltBytes = decodeBase64Url(salt, 16);
    const prefix = utf8.encode(`send/v2/passphrase/${id}/`);
    const pbkdf2Salt = new Uint8Array(prefix.length + saltBytes.length);
    pbkdf2Salt.set(prefix, 0);
    pbkdf2Salt.set(saltBytes, prefix.length);
    const baseKey = await crypto.subtle.importKey("raw", utf8.encode(passphrase), "PBKDF2", false, [
      "deriveBits",
    ]);
    const passBits = new Uint8Array(
      await crypto.subtle.deriveBits(
        { name: "PBKDF2", hash: "SHA-256", salt: pbkdf2Salt, iterations },
        baseKey,
        256,
      ),
    );
    ikm = new Uint8Array(rootBytes.length + passBits.length);
    ikm.set(rootBytes, 0);
    ikm.set(passBits, rootBytes.length);
    suffix = "+passphrase";
  }
  const hkdfKey = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveKey"]);
  const derive = (context) =>
    crypto.subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: utf8.encode(id),
        info: utf8.encode(`send/v2/${context}${suffix}`),
      },
      hkdfKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
  const [manifest, chunk] = await Promise.all([derive("manifest"), derive("chunk")]);
  return { manifest, chunk };
}

async function encryptAes(key, aad, plaintext) {
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: nonce, additionalData: utf8.encode(aad), tagLength: 128 },
      key,
      new Uint8Array(plaintext),
    ),
  );
  const out = new Uint8Array(12 + ct.length);
  out.set(nonce, 0);
  out.set(ct, 12);
  return out;
}

async function decryptAes(key, aad, envelope) {
  if (envelope.length < ENVELOPE_OVERHEAD) throw new Error("Decryption failed.");
  try {
    return new Uint8Array(
      await crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv: new Uint8Array(envelope.slice(0, 12)),
          additionalData: utf8.encode(aad),
          tagLength: 128,
        },
        key,
        new Uint8Array(envelope.slice(12)),
      ),
    );
  } catch {
    throw new Error("Decryption failed (wrong link key, passphrase, or tampered ciphertext).");
  }
}

// Client-side WebAuthn ES256 signature verification (zero dependencies).
function derToRawP256(der) {
  if (der.length < 8 || der.length > 74 || der[0] !== 0x30) throw new Error("invalid_der");
  let offset = 1;
  let seqLen = der[offset++] ?? 0;
  if (seqLen & 0x80) {
    if (seqLen !== 0x81) throw new Error("invalid_der");
    seqLen = der[offset++] ?? 0;
  }
  if (offset + seqLen !== der.length) throw new Error("invalid_der");
  const readInt = () => {
    if (der[offset++] !== 0x02) throw new Error("invalid_der");
    const len = der[offset++] ?? 0;
    if (len < 1 || len > 33 || offset + len > der.length) throw new Error("invalid_der");
    let slice = der.subarray(offset, offset + len);
    offset += len;
    if (slice[0] === 0x00) {
      if (slice.length === 1 || ((slice[1] ?? 0) & 0x80) === 0) throw new Error("invalid_der");
      slice = slice.subarray(1);
    } else if ((slice[0] ?? 0) & 0x80) {
      throw new Error("invalid_der");
    }
    if (slice.length > 32) throw new Error("invalid_der");
    const padded = new Uint8Array(32);
    padded.set(slice, 32 - slice.length);
    return padded;
  };
  const r = readInt();
  const s = readInt();
  if (offset !== der.length) throw new Error("invalid_der");
  const out = new Uint8Array(64);
  out.set(r, 0);
  out.set(s, 32);
  return out;
}

async function computeKeyFingerprint(spkiB64) {
  const spki = decodeBase64Url(spkiB64);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", spki));
  const hex = Array.from(digest.slice(0, 16), (b) => b.toString(16).padStart(2, "0").toUpperCase());
  const pairs = [];
  for (let i = 0; i < hex.length; i += 2) pairs.push(`${hex[i]}${hex[i + 1]}`);
  return `sha256:${pairs.join(":")}`;
}

export async function verifyPasskeySignatureEvidence({
  evidence,
  id,
  manifestSha256,
  chunksRootSha256,
  chunkCount,
  cipherBytes,
  ttlSeconds,
  burnAfterRead,
  hasPassphrase,
  expiresAt,
  expectedOrigin,
}) {
  if (!evidence) return { signed: false, verified: false };
  try {
    const url = new URL(expectedOrigin);
    if (
      evidence.version !== 2 ||
      evidence.manifestSha256 !== manifestSha256 ||
      evidence.chunksRootSha256 !== chunksRootSha256
    ) {
      return { signed: true, verified: false, reason: "digest_mismatch" };
    }
    const signingPayload = {
      v: 2,
      action: "send-approve",
      id,
      manifestSha256,
      chunksRootSha256,
      chunkCount,
      cipherBytes,
      ttlSeconds,
      burnAfterRead,
      hasPassphrase,
      expiresAt,
      approvalNonce: evidence.approvalNonce,
    };
    const expectedChallenge = await sha256Base64Url(utf8.encode(JSON.stringify(signingPayload)));
    const clientDataBytes = decodeBase64Url(evidence.clientDataJSON);
    const clientData = JSON.parse(
      new TextDecoder("utf-8", { fatal: true }).decode(clientDataBytes),
    );
    if (
      clientData.type !== "webauthn.get" ||
      clientData.challenge !== expectedChallenge ||
      clientData.origin !== url.origin ||
      clientData.crossOrigin === true
    ) {
      return { signed: true, verified: false, reason: "client_data_mismatch" };
    }
    const authData = decodeBase64Url(evidence.authenticatorData);
    if (authData.length < 37) return { signed: true, verified: false, reason: "invalid_auth_data" };
    const rpIdHash = new Uint8Array(
      await crypto.subtle.digest("SHA-256", utf8.encode(url.hostname)),
    );
    for (let i = 0; i < 32; i++) {
      if (authData[i] !== rpIdHash[i]) {
        return { signed: true, verified: false, reason: "rp_id_mismatch" };
      }
    }
    if ((authData[32] & 0x05) !== 0x05) {
      return { signed: true, verified: false, reason: "user_verification_required" };
    }
    const clientDataHash = new Uint8Array(await crypto.subtle.digest("SHA-256", clientDataBytes));
    const signedData = new Uint8Array(authData.length + clientDataHash.length);
    signedData.set(authData, 0);
    signedData.set(clientDataHash, authData.length);
    const rawSig = derToRawP256(decodeBase64Url(evidence.signature));
    const pubKey = await crypto.subtle.importKey(
      "spki",
      decodeBase64Url(evidence.publicKeySpki),
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
    const valid = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      pubKey,
      rawSig,
      signedData,
    );
    const fingerprint = await computeKeyFingerprint(evidence.publicKeySpki);
    if (!valid || fingerprint !== evidence.keyFingerprint) {
      return { signed: true, verified: false, reason: "signature_invalid" };
    }
    return {
      signed: true,
      verified: true,
      keyFingerprint: fingerprint,
      label: evidence.label,
      signedAt: evidence.signedAt,
    };
  } catch {
    return { signed: true, verified: false, reason: "verification_failed" };
  }
}

async function apiFetch(
  origin,
  path,
  { method = "GET", token, claimToken, body, contentType } = {},
) {
  const headers = new Headers();
  if (token) headers.set("Authorization", `Bearer ${token}`);
  if (claimToken) headers.set("X-Send-Claim", claimToken);
  if (method !== "GET" && method !== "HEAD") headers.set("Origin", origin);
  if (contentType) headers.set("Content-Type", contentType);
  const res = await fetch(`${origin}${path}`, {
    method,
    headers,
    body,
    cache: "no-store",
    redirect: "error",
  });
  return res;
}

export async function uploadTransfer({
  origin = DEFAULT_ORIGIN,
  bytes,
  kind = "text",
  name = "文章.txt",
  mime = "text/plain;charset=utf-8",
  ttlSeconds = 86_400,
  burnAfterRead = false,
  passphrase,
  passphraseIterations = PBKDF2_DEFAULT_ITERATIONS,
  requireApproval = false,
  approvalTtlSeconds = 1_200,
}) {
  if (!TTL_OPTIONS.includes(ttlSeconds)) {
    throw new Error("ttlSeconds must be 3600, 86400, or 604800.");
  }
  const size = bytes.byteLength;
  if (kind === "text" && size > MAX_BUFFERED_BYTES) throw new Error("Text exceeds 100 MB limit.");
  if (size > MAX_PLAIN_BYTES) throw new Error("File exceeds 10 GB limit.");

  const canonicalOrigin = new URL(origin).origin;
  const secrets = generateSecrets();
  const chunkCount = Math.max(1, Math.ceil(size / CHUNK_BYTES));
  const hasPassphrase = typeof passphrase === "string" && passphrase.length > 0;
  const useV2 = burnAfterRead || hasPassphrase || requireApproval;
  const passphraseSalt = hasPassphrase ? generatePassphraseSalt() : undefined;

  const keys = useV2
    ? await deriveKeysV2(
        secrets.key,
        secrets.id,
        hasPassphrase
          ? { passphrase, salt: passphraseSalt, iterations: passphraseIterations }
          : undefined,
      )
    : await deriveKeysV1(secrets.key, secrets.id);

  const manifest = useV2
    ? {
        version: 2,
        id: secrets.id,
        kind,
        name: String(name).slice(0, 255),
        mime: String(mime).slice(0, 255),
        size,
        chunkCount,
        chunkBytes: CHUNK_BYTES,
        ttlSeconds,
        burnAfterRead,
        hasPassphrase,
      }
    : {
        version: 1,
        id: secrets.id,
        kind,
        name: String(name).slice(0, 255),
        mime: String(mime).slice(0, 255),
        size,
        chunkCount,
        chunkBytes: CHUNK_BYTES,
        ttlSeconds,
      };

  const manifestAad = useV2
    ? `send/v2/${secrets.id}/manifest/${burnAfterRead ? 1 : 0}/${hasPassphrase ? 1 : 0}`
    : `send/v1/${secrets.id}/manifest`;
  const encManifestBytes = await encryptAes(
    keys.manifest,
    manifestAad,
    utf8.encode(JSON.stringify(manifest)),
  );
  const encryptedManifest = encodeBase64Url(encManifestBytes);

  const createPayload = {
    id: secrets.id,
    readTokenHash: await hashSecret(secrets.readToken),
    manageTokenHash: await hashSecret(secrets.manageToken),
    encryptedManifest,
    cipherBytes: size + ENVELOPE_OVERHEAD * chunkCount,
    chunkCount,
    ttlSeconds,
    ...(useV2
      ? {
          version: 2,
          burnAfterRead,
          ...(hasPassphrase ? { passphraseSalt, passphraseIterations } : {}),
          requireApproval,
          ...(requireApproval
            ? { approvalTokenHash: await hashSecret(secrets.approvalToken), approvalTtlSeconds }
            : {}),
        }
      : {}),
  };

  const createRes = await apiFetch(canonicalOrigin, "/api/transfers", {
    method: "POST",
    body: JSON.stringify(createPayload),
    contentType: "application/json",
  });
  if (createRes.status !== 201) {
    throw new Error(`Failed to create transfer (HTTP ${createRes.status}).`);
  }
  const created = await createRes.json();

  try {
    for (let index = 0; index < chunkCount; index++) {
      const slice = bytes.subarray(index * CHUNK_BYTES, (index + 1) * CHUNK_BYTES);
      const chunkAad = useV2
        ? `send/v2/${secrets.id}/chunk/${index}/${burnAfterRead ? 1 : 0}/${hasPassphrase ? 1 : 0}`
        : `send/v1/${secrets.id}/chunk/${index}`;
      const encrypted = await encryptAes(keys.chunk, chunkAad, slice);
      const putRes = await apiFetch(
        canonicalOrigin,
        `/api/transfers/${secrets.id}/chunks/${index}`,
        {
          method: "PUT",
          token: secrets.manageToken,
          body: encrypted,
          contentType: "application/octet-stream",
        },
      );
      if (putRes.status !== 201) {
        throw new Error(`Chunk ${index} upload failed (HTTP ${putRes.status}).`);
      }
    }
    const compRes = await apiFetch(canonicalOrigin, `/api/transfers/${secrets.id}/complete`, {
      method: "POST",
      token: secrets.manageToken,
      body: "{}",
      contentType: "application/json",
    });
    if (compRes.status !== 200) {
      throw new Error(`Complete failed (HTTP ${compRes.status}).`);
    }
    const completed = await compRes.json();
    const readUrl = buildReadUrl(canonicalOrigin, secrets);
    const manageUrl = buildManageUrl(canonicalOrigin, secrets);
    const approvalUrl = requireApproval ? buildApprovalUrl(canonicalOrigin, secrets) : undefined;

    return {
      id: secrets.id,
      state: completed.state ?? "ready",
      origin: canonicalOrigin,
      readUrl,
      manageUrl,
      ...(approvalUrl ? { approvalUrl } : {}),
      expiresAt: completed.expiresAt ?? created.expiresAt,
      approvalExpiresAt: completed.approvalExpiresAt ?? created.approvalExpiresAt ?? null,
      manifestSha256:
        completed.manifestSha256 ??
        created.manifestSha256 ??
        (await sha256Base64Url(encManifestBytes)),
      chunksRootSha256: completed.chunksRootSha256 ?? "",
      burnAfterRead,
      hasPassphrase,
      secrets,
    };
  } catch (error) {
    await apiFetch(canonicalOrigin, `/api/transfers/${secrets.id}`, {
      method: "DELETE",
      token: secrets.manageToken,
    }).catch(() => {});
    throw error;
  }
}

export async function inspectTransfer(readUrl, { passphrase } = {}) {
  const link = parseLink(readUrl, "r");
  const res = await apiFetch(link.origin, `/api/transfers/${link.id}`, {
    method: "GET",
    token: link.readToken,
  });
  if (res.status !== 200) {
    throw new Error(`Transfer unavailable (HTTP ${res.status}).`);
  }
  const record = await res.json();
  const isV2 = record.version === 2;
  const burnAfterRead = isV2 && record.burnAfterRead === true;
  const requiresPasscode = Boolean(isV2 && record.passphraseSalt);
  const encManifestBytes = decodeBase64Url(record.encryptedManifest);
  const actualManifestSha256 = await sha256Base64Url(encManifestBytes);

  if (isV2 && record.manifestSha256 && record.manifestSha256 !== actualManifestSha256) {
    throw new Error("Manifest SHA-256 digest mismatch.");
  }

  const passkeySignature = isV2
    ? await verifyPasskeySignatureEvidence({
        evidence: record.signature,
        id: record.id,
        manifestSha256: actualManifestSha256,
        chunksRootSha256: record.chunksRootSha256 ?? "",
        chunkCount: record.chunkCount,
        cipherBytes: record.cipherBytes,
        ttlSeconds: record.ttlSeconds,
        burnAfterRead,
        hasPassphrase: requiresPasscode,
        expiresAt: record.expiresAt,
        expectedOrigin: link.origin,
      })
    : { signed: false, verified: false };

  let manifest = null;
  let manifestDecrypted = false;
  if (!requiresPasscode || (typeof passphrase === "string" && passphrase.length > 0)) {
    const keys = isV2
      ? await deriveKeysV2(
          link.key,
          link.id,
          requiresPasscode
            ? {
                passphrase,
                salt: record.passphraseSalt,
                iterations: record.passphraseIterations ?? PBKDF2_DEFAULT_ITERATIONS,
              }
            : undefined,
        )
      : await deriveKeysV1(link.key, link.id);
    const aad = isV2
      ? `send/v2/${link.id}/manifest/${burnAfterRead ? 1 : 0}/${requiresPasscode ? 1 : 0}`
      : `send/v1/${link.id}/manifest`;
    const plain = await decryptAes(keys.manifest, aad, encManifestBytes);
    manifest = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(plain));
    const expectedVersion = isV2 ? 2 : 1;
    if (
      !manifest ||
      typeof manifest !== "object" ||
      Array.isArray(manifest) ||
      manifest.version !== expectedVersion ||
      manifest.id !== link.id ||
      (manifest.kind !== "file" && manifest.kind !== "text") ||
      typeof manifest.name !== "string" ||
      typeof manifest.mime !== "string" ||
      !Number.isSafeInteger(manifest.size) ||
      manifest.size < 0 ||
      manifest.size > MAX_PLAIN_BYTES ||
      manifest.chunkBytes !== CHUNK_BYTES ||
      !Number.isSafeInteger(manifest.chunkCount) ||
      manifest.chunkCount !== Math.max(1, Math.ceil(manifest.size / CHUNK_BYTES)) ||
      manifest.chunkCount !== record.chunkCount ||
      record.cipherBytes !== manifest.size + ENVELOPE_OVERHEAD * manifest.chunkCount ||
      (isV2 &&
        (manifest.burnAfterRead !== burnAfterRead || manifest.hasPassphrase !== requiresPasscode))
    ) {
      throw new Error("マニフェストのメタデータが一致しません。");
    }
    manifestDecrypted = true;
  }

  return {
    origin: link.origin,
    transferId: link.id,
    version: isV2 ? 2 : 1,
    expiresAt: record.expiresAt,
    burnAfterRead,
    hasPassphrase: requiresPasscode,
    manifestDecrypted,
    manifest,
    safeName: manifest ? safeDownloadName(manifest.name) : null,
    passkeySignature,
    record,
    link,
  };
}

async function readBoundedResponse(res, expectedBytes) {
  const declared = res.headers.get("content-length");
  if (declared !== null && (!/^\d+$/.test(declared) || Number(declared) > expectedBytes)) {
    await res.body?.cancel().catch(() => {});
    throw new Error("Chunk response size exceeds expected bound.");
  }
  if (!res.body) throw new Error("Empty chunk response body.");
  const reader = res.body.getReader();
  const output = new Uint8Array(expectedBytes);
  let offset = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value.byteLength > expectedBytes - offset) {
        await reader.cancel().catch(() => {});
        throw new Error("Chunk response exceeded expected byte length.");
      }
      output.set(value, offset);
      offset += value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }
  if (offset !== expectedBytes) {
    throw new Error("Chunk response truncated or mismatched length.");
  }
  return output;
}

export async function receiveTransfer(readUrl, { passphrase, outputDir, outputFile } = {}) {
  const info = await inspectTransfer(readUrl, { passphrase });
  if (info.hasPassphrase && !info.manifestDecrypted) {
    throw new Error("Passphrase is required to decrypt this transfer.");
  }
  const { record, manifest, link, burnAfterRead, hasPassphrase } = info;
  const isV2 = info.version === 2;

  // Validate destination path BEFORE claiming/consuming a burn-after-read transfer.
  let saveMode = null;
  let saveDir = null;
  let saveStartCounter = 0;
  let targetSavePath = null;
  if (outputFile) {
    const target = resolve(outputFile);
    let targetLstat;
    try {
      targetLstat = tryLstatSync(target);
    } catch (err) {
      if (err && typeof err === "object" && "code" in err && err.code === "ENAMETOOLONG") {
        const localized = new Error(
          "保存先のパスが長すぎるため保存できません（転送は消費されていません）。",
        );
        localized.code = "ENAMETOOLONG";
        throw localized;
      }
      throw err;
    }
    if (targetLstat) {
      if (targetLstat.isSymbolicLink()) {
        throw new Error(
          "シンボリックリンク経由での保存は拒否しました（転送は消費されていません）。",
        );
      }
      if (targetLstat.isDirectory()) {
        const realDir = realpathSync(target);
        const pre = validateDirCandidateBeforeClaim(realDir, manifest.name);
        saveMode = "dir";
        saveDir = realDir;
        saveStartCounter = pre.counter;
      } else {
        if (!targetLstat.isFile()) {
          throw new Error(
            "保存先は通常ファイルまたはディレクトリである必要があります（転送は消費されていません）。",
          );
        }
        const realParent = realpathSync(resolve(target, ".."));
        saveMode = "file";
        targetSavePath = join(realParent, basename(target));
      }
    } else {
      const parent = resolve(target, "..");
      if (!existsSync(parent) || !statSync(parent).isDirectory()) {
        throw new Error("保存先の親ディレクトリが存在しません（転送は消費されていません）。");
      }
      const realParent = realpathSync(parent);
      try {
        accessSync(realParent, fsConstants.W_OK);
      } catch {
        throw new Error(
          "保存先の親ディレクトリに書き込み権限がありません（転送は消費されていません）。",
        );
      }
      saveMode = "file";
      targetSavePath = join(realParent, basename(target));
    }
  } else if (outputDir) {
    const resolvedDir = resolve(outputDir);
    const existingDir = tryLstatSync(resolvedDir);
    if (!existingDir) {
      mkdirSync(resolvedDir, { recursive: true });
    }
    let realDir;
    try {
      realDir = realpathSync(resolvedDir);
    } catch {
      throw new Error("outputDir はディレクトリではありません（転送は消費されていません）。");
    }
    if (!statSync(realDir).isDirectory()) {
      throw new Error("outputDir はディレクトリではありません（転送は消費されていません）。");
    }
    const pre = validateDirCandidateBeforeClaim(realDir, manifest.name);
    saveMode = "dir";
    saveDir = realDir;
    saveStartCounter = pre.counter;
  }

  const keys = isV2
    ? await deriveKeysV2(
        link.key,
        link.id,
        hasPassphrase
          ? {
              passphrase,
              salt: record.passphraseSalt,
              iterations: record.passphraseIterations ?? PBKDF2_DEFAULT_ITERATIONS,
            }
          : undefined,
      )
    : await deriveKeysV1(link.key, link.id);

  let claimToken;
  if (burnAfterRead) {
    const claimRes = await apiFetch(link.origin, `/api/transfers/${link.id}/claim`, {
      method: "POST",
      token: link.readToken,
      body: "{}",
      contentType: "application/json",
    });
    if (claimRes.status !== 200) {
      throw new Error(`Transfer unavailable or already burned (HTTP ${claimRes.status}).`);
    }
    const claimJson = await claimRes.json();
    claimToken = claimJson.claimToken;
  }

  const parts = [];
  const chunkHashes = [];
  let totalPlain = 0;
  for (let index = 0; index < manifest.chunkCount; index++) {
    const expectedPlain = Math.min(CHUNK_BYTES, manifest.size - index * CHUNK_BYTES);
    const expectedCipher = expectedPlain + ENVELOPE_OVERHEAD;
    const res = await apiFetch(link.origin, `/api/transfers/${link.id}/chunks/${index}`, {
      method: "GET",
      token: link.readToken,
      claimToken,
    });
    if (res.status !== 200) {
      await res.body?.cancel().catch(() => {});
      throw new Error(`Chunk ${index} download failed (HTTP ${res.status}).`);
    }
    const encBytes = await readBoundedResponse(res, expectedCipher);
    chunkHashes.push(await sha256Base64Url(encBytes));
    const aad = isV2
      ? `send/v2/${link.id}/chunk/${index}/${burnAfterRead ? 1 : 0}/${hasPassphrase ? 1 : 0}`
      : `send/v1/${link.id}/chunk/${index}`;
    const plain = await decryptAes(keys.chunk, aad, encBytes);
    parts.push(plain);
    totalPlain += plain.byteLength;
  }
  if (totalPlain !== manifest.size) {
    throw new Error("Decrypted size mismatch.");
  }
  if (isV2 && record.chunksRootSha256) {
    const computedRoot = await sha256Base64Url(utf8.encode(chunkHashes.join("\n")));
    if (computedRoot !== record.chunksRootSha256) {
      throw new Error("Ciphertext chunks root digest mismatch.");
    }
  }

  const plaintext = Buffer.concat(
    parts.map((p) => Buffer.from(p.buffer, p.byteOffset, p.byteLength)),
  );
  const sha256 = createHash("sha256").update(plaintext).digest("hex");

  let savedPath = null;
  let savedSafeName = safeDownloadName(manifest.name);
  if (saveMode === "dir" && saveDir) {
    const written = writeFileSecureInDir(saveDir, manifest.name, plaintext, saveStartCounter);
    savedPath = written.path;
    savedSafeName = written.safeName;
  } else if (saveMode === "file" && targetSavePath) {
    if (tryLstatSync(targetSavePath)?.isSymbolicLink()) {
      throw new Error("シンボリックリンク経由での保存は拒否しました。");
    }
    const flags = fsConstants.O_WRONLY | fsConstants.O_CREAT | (fsConstants.O_NOFOLLOW ?? 0);
    const fd = openSync(targetSavePath, flags, 0o600);
    try {
      if (!fstatSync(fd).isFile()) {
        throw new Error("保存先は通常ファイルである必要があります。");
      }
      if (process.platform !== "win32") {
        fchmodSync(fd, 0o600);
      }
      ftruncateSync(fd, 0);
      writeFileSync(fd, plaintext);
    } finally {
      closeSync(fd);
    }
    savedPath = targetSavePath;
  }

  return {
    transferId: link.id,
    manifest,
    safeName: savedSafeName,
    plaintext,
    sha256,
    savedPath,
    burnAfterRead,
    hasPassphrase,
    expiresAt: info.expiresAt,
    passkeySignature: info.passkeySignature,
  };
}

export async function getTransferStatus(manageUrl) {
  const link = parseLink(manageUrl, "m");
  const res = await apiFetch(link.origin, `/api/transfers/${link.id}/manage`, {
    method: "GET",
    token: link.manageToken,
  });
  if (res.status !== 200) {
    throw new Error(`Status check failed (HTTP ${res.status}).`);
  }
  return res.json();
}

export async function revokeTransfer(manageUrl) {
  const link = parseLink(manageUrl, "m");
  const res = await apiFetch(link.origin, `/api/transfers/${link.id}`, {
    method: "DELETE",
    token: link.manageToken,
  });
  if (res.status !== 204) {
    throw new Error(`Revoke failed (HTTP ${res.status}).`);
  }
}

export async function rejectApproval(approvalUrl) {
  const link = parseLink(approvalUrl, "a");
  const res = await apiFetch(link.origin, `/api/transfers/${link.id}/approval/reject`, {
    method: "POST",
    token: link.approvalToken,
    body: "{}",
    contentType: "application/json",
  });
  if (res.status !== 200) {
    throw new Error(`Reject failed (HTTP ${res.status}).`);
  }
  return res.json();
}
