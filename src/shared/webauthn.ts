import type {
  ApprovalSigningPayload,
  PasskeySignatureEvidence,
  PasskeyVerificationResult,
  TtlSeconds,
} from "./protocol";

const utf8 = new TextEncoder();

function encodeBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let offset = 0; offset < bytes.length; offset += 8192) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 8192));
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function decodeBase64Url(value: string, expectedBytes?: number): Uint8Array<ArrayBuffer> {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/.test(value) || value.length % 4 === 1) {
    throw new Error("invalid_base64url");
  }
  const padded =
    value.replaceAll("-", "+").replaceAll("_", "/") + "=".repeat((4 - (value.length % 4)) % 4);
  const raw = atob(padded);
  const bytes = Uint8Array.from(raw, (c) => c.charCodeAt(0));
  if (
    (expectedBytes !== undefined && bytes.length !== expectedBytes) ||
    encodeBase64Url(bytes) !== value
  ) {
    throw new Error("invalid_base64url");
  }
  return bytes;
}

function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  return diff === 0;
}

async function sha256Bytes(
  data: Uint8Array<ArrayBuffer> | Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array(data)));
}

export async function sha256Base64Url(data: Uint8Array<ArrayBuffer> | Uint8Array): Promise<string> {
  return encodeBase64Url(await sha256Bytes(data));
}

export async function computeChunksRootSha256(chunkHashes: readonly string[]): Promise<string> {
  return sha256Base64Url(utf8.encode(chunkHashes.join("\n")));
}

export async function computeKeyFingerprint(publicKeySpkiBase64Url: string): Promise<string> {
  const spki = decodeBase64Url(publicKeySpkiBase64Url);
  const digest = await sha256Bytes(spki);
  // Display-friendly colon-separated hex of the first 16 bytes (128-bit fingerprint) prefixed with sha256:
  const hex = Array.from(digest.slice(0, 16), (b) => b.toString(16).padStart(2, "0").toUpperCase());
  const pairs: string[] = [];
  for (let i = 0; i < hex.length; i += 2) {
    pairs.push(`${hex[i]}${hex[i + 1]}`);
  }
  return `sha256:${pairs.join(":")}`;
}

export function buildApprovalSigningPayload(params: {
  id: string;
  manifestSha256: string;
  chunksRootSha256: string;
  chunkCount: number;
  cipherBytes: number;
  ttlSeconds: TtlSeconds;
  burnAfterRead: boolean;
  hasPassphrase: boolean;
  expiresAt: number;
  approvalNonce: string;
}): ApprovalSigningPayload {
  return {
    v: 2,
    action: "send-approve",
    id: params.id,
    manifestSha256: params.manifestSha256,
    chunksRootSha256: params.chunksRootSha256,
    chunkCount: params.chunkCount,
    cipherBytes: params.cipherBytes,
    ttlSeconds: params.ttlSeconds,
    burnAfterRead: params.burnAfterRead,
    hasPassphrase: params.hasPassphrase,
    expiresAt: params.expiresAt,
    approvalNonce: params.approvalNonce,
  };
}

export async function computeApprovalChallenge(payload: ApprovalSigningPayload): Promise<string> {
  return sha256Base64Url(utf8.encode(JSON.stringify(payload)));
}

// Strict minimal CBOR decoder sufficient for WebAuthn attestationObject & COSE_Key maps.
type CborValue =
  | number
  | string
  | Uint8Array
  | CborValue[]
  | Map<number | string, CborValue>
  | boolean
  | null;

function readCbor(bytes: Uint8Array, start = 0, depth = 0): { value: CborValue; next: number } {
  if (depth > 8 || start >= bytes.length) throw new Error("invalid_cbor");
  const initial = bytes[start] ?? 0;
  const major = initial >> 5;
  const additional = initial & 0x1f;
  let offset = start + 1;

  const readLength = (): number => {
    if (additional < 24) return additional;
    if (additional === 24) {
      if (offset + 1 > bytes.length) throw new Error("invalid_cbor");
      const v = bytes[offset] ?? 0;
      offset += 1;
      return v;
    }
    if (additional === 25) {
      if (offset + 2 > bytes.length) throw new Error("invalid_cbor");
      const v = ((bytes[offset] ?? 0) << 8) | (bytes[offset + 1] ?? 0);
      offset += 2;
      return v;
    }
    if (additional === 26) {
      if (offset + 4 > bytes.length) throw new Error("invalid_cbor");
      const v =
        (((bytes[offset] ?? 0) << 24) >>> 0) +
        ((bytes[offset + 1] ?? 0) << 16) +
        ((bytes[offset + 2] ?? 0) << 8) +
        (bytes[offset + 3] ?? 0);
      offset += 4;
      return v;
    }
    throw new Error("unsupported_cbor_length");
  };

  if (major === 0) return { value: readLength(), next: offset };
  if (major === 1) return { value: -1 - readLength(), next: offset };
  if (major === 2) {
    const len = readLength();
    if (offset + len > bytes.length) throw new Error("invalid_cbor");
    return { value: bytes.slice(offset, offset + len), next: offset + len };
  }
  if (major === 3) {
    const len = readLength();
    if (offset + len > bytes.length) throw new Error("invalid_cbor");
    const text = new TextDecoder("utf-8", { fatal: true }).decode(
      bytes.subarray(offset, offset + len),
    );
    return { value: text, next: offset + len };
  }
  if (major === 4) {
    const len = readLength();
    const list: CborValue[] = [];
    for (let i = 0; i < len; i++) {
      const item = readCbor(bytes, offset, depth + 1);
      list.push(item.value);
      offset = item.next;
    }
    return { value: list, next: offset };
  }
  if (major === 5) {
    const len = readLength();
    const map = new Map<number | string, CborValue>();
    for (let i = 0; i < len; i++) {
      const k = readCbor(bytes, offset, depth + 1);
      if (typeof k.value !== "number" && typeof k.value !== "string")
        throw new Error("invalid_cbor_key");
      const v = readCbor(bytes, k.next, depth + 1);
      map.set(k.value, v.value);
      offset = v.next;
    }
    return { value: map, next: offset };
  }
  if (major === 7) {
    if (additional === 20) return { value: false, next: offset };
    if (additional === 21) return { value: true, next: offset };
    if (additional === 22) return { value: null, next: offset };
    throw new Error("unsupported_cbor_simple");
  }
  throw new Error("unsupported_cbor_major");
}

// Strict ASN.1 DER ECDSA signature <-> 64-byte IEEE P1363 raw (r || s) for P-256.
export function derToRawP256(der: Uint8Array): Uint8Array<ArrayBuffer> {
  if (der.length < 8 || der.length > 74 || der[0] !== 0x30) throw new Error("invalid_der");
  let offset = 1;
  let seqLen = der[offset++] ?? 0;
  if (seqLen & 0x80) {
    if (seqLen !== 0x81) throw new Error("invalid_der");
    seqLen = der[offset++] ?? 0;
  }
  if (offset + seqLen !== der.length) throw new Error("invalid_der");

  const readInt = (): Uint8Array => {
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

export function rawToDerP256(raw: Uint8Array): Uint8Array<ArrayBuffer> {
  if (raw.length !== 64) throw new Error("invalid_raw_signature");
  const encodeInt = (part: Uint8Array): Uint8Array => {
    let start = 0;
    while (start < part.length - 1 && part[start] === 0) start++;
    const trimmed = part.subarray(start);
    const needsZero = ((trimmed[0] ?? 0) & 0x80) !== 0;
    const out = new Uint8Array(2 + trimmed.length + (needsZero ? 1 : 0));
    out[0] = 0x02;
    out[1] = trimmed.length + (needsZero ? 1 : 0);
    if (needsZero) {
      out[2] = 0x00;
      out.set(trimmed, 3);
    } else {
      out.set(trimmed, 2);
    }
    return out;
  };
  const r = encodeInt(raw.subarray(0, 32));
  const s = encodeInt(raw.subarray(32, 64));
  const seq = new Uint8Array(2 + r.length + s.length);
  seq[0] = 0x30;
  seq[1] = r.length + s.length;
  seq.set(r, 2);
  seq.set(s, 2 + r.length);
  return seq;
}

function parseClientData(
  clientDataJSONB64: string,
  expectedType: "webauthn.create" | "webauthn.get",
  expectedChallenge: string,
  expectedOrigin: string,
): Uint8Array<ArrayBuffer> {
  const bytes = decodeBase64Url(clientDataJSONB64);
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    throw new Error("invalid_client_data");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("invalid_client_data");
  }
  const data = parsed as Record<string, unknown>;
  if (
    data.type !== expectedType ||
    data.challenge !== expectedChallenge ||
    data.origin !== expectedOrigin ||
    data.crossOrigin === true
  ) {
    throw new Error("client_data_mismatch");
  }
  return bytes;
}

export async function verifyWebAuthnRegistration(params: {
  credentialId: string;
  rawId: string;
  clientDataJSON: string;
  attestationObject: string;
  expectedChallenge: string;
  expectedOrigin: string;
  expectedRpId: string;
}): Promise<{
  credentialId: string;
  publicKeySpki: string;
  keyFingerprint: string;
  signCount: number;
}> {
  if (params.credentialId !== params.rawId) throw new Error("credential_id_mismatch");
  const expectedCredId = decodeBase64Url(params.rawId);
  if (expectedCredId.length < 16 || expectedCredId.length > 1023) {
    throw new Error("invalid_credential_id");
  }

  parseClientData(
    params.clientDataJSON,
    "webauthn.create",
    params.expectedChallenge,
    params.expectedOrigin,
  );

  const attBytes = decodeBase64Url(params.attestationObject);
  const decoded = readCbor(attBytes, 0);
  if (decoded.next !== attBytes.length || !(decoded.value instanceof Map)) {
    throw new Error("invalid_attestation_object");
  }
  const authData = decoded.value.get("authData");
  if (!(authData instanceof Uint8Array) || authData.length < 55) {
    throw new Error("invalid_auth_data");
  }

  const expectedRpIdHash = await sha256Bytes(utf8.encode(params.expectedRpId));
  if (!equalBytes(authData.subarray(0, 32), expectedRpIdHash)) {
    throw new Error("rp_id_mismatch");
  }
  const flags = authData[32] ?? 0;
  // Require UP (0x01), UV (0x04), and AT (0x40)
  if ((flags & 0x45) !== 0x45) {
    throw new Error("flags_mismatch");
  }
  const signCount =
    (((authData[33] ?? 0) << 24) >>> 0) +
    ((authData[34] ?? 0) << 16) +
    ((authData[35] ?? 0) << 8) +
    (authData[36] ?? 0);

  const credIdLen = ((authData[53] ?? 0) << 8) | (authData[54] ?? 0);
  if (55 + credIdLen >= authData.length) throw new Error("invalid_attested_credential");
  const attestedCredId = authData.subarray(55, 55 + credIdLen);
  if (!equalBytes(attestedCredId, expectedCredId)) {
    throw new Error("credential_id_mismatch");
  }

  const coseOffset = 55 + credIdLen;
  const cose = readCbor(authData, coseOffset);
  if (!(cose.value instanceof Map)) throw new Error("invalid_cose_key");
  const kty = cose.value.get(1);
  const alg = cose.value.get(3);
  const crv = cose.value.get(-1);
  const x = cose.value.get(-2);
  const y = cose.value.get(-3);
  if (
    kty !== 2 ||
    alg !== -7 ||
    crv !== 1 ||
    !(x instanceof Uint8Array) ||
    x.length !== 32 ||
    !(y instanceof Uint8Array) ||
    y.length !== 32
  ) {
    throw new Error("unsupported_key_algorithm");
  }

  const uncompressed = new Uint8Array(65);
  uncompressed[0] = 0x04;
  uncompressed.set(x, 1);
  uncompressed.set(y, 33);

  const publicKey = await crypto.subtle.importKey(
    "raw",
    uncompressed,
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["verify"],
  );
  const spki = new Uint8Array(await crypto.subtle.exportKey("spki", publicKey));
  const publicKeySpki = encodeBase64Url(spki);
  const keyFingerprint = await computeKeyFingerprint(publicKeySpki);

  return {
    credentialId: params.credentialId,
    publicKeySpki,
    keyFingerprint,
    signCount,
  };
}

export async function verifyWebAuthnAssertion(params: {
  authenticatorData: string;
  clientDataJSON: string;
  signature: string;
  publicKeySpki: string;
  expectedChallenge: string;
  expectedOrigin: string;
  expectedRpId: string;
}): Promise<{
  valid: boolean;
  signCount: number;
  keyFingerprint?: string;
  reason?: string;
}> {
  try {
    const clientDataBytes = parseClientData(
      params.clientDataJSON,
      "webauthn.get",
      params.expectedChallenge,
      params.expectedOrigin,
    );
    const authData = decodeBase64Url(params.authenticatorData);
    if (authData.length < 37) return { valid: false, signCount: 0, reason: "invalid_auth_data" };

    const expectedRpIdHash = await sha256Bytes(utf8.encode(params.expectedRpId));
    if (!equalBytes(authData.subarray(0, 32), expectedRpIdHash)) {
      return { valid: false, signCount: 0, reason: "rp_id_mismatch" };
    }
    const flags = authData[32] ?? 0;
    // Require UP (0x01) and UV (0x04)
    if ((flags & 0x05) !== 0x05) {
      return { valid: false, signCount: 0, reason: "user_verification_required" };
    }
    const signCount =
      (((authData[33] ?? 0) << 24) >>> 0) +
      ((authData[34] ?? 0) << 16) +
      ((authData[35] ?? 0) << 8) +
      (authData[36] ?? 0);

    const clientDataHash = await sha256Bytes(clientDataBytes);
    const signedData = new Uint8Array(authData.length + clientDataHash.length);
    signedData.set(authData, 0);
    signedData.set(clientDataHash, authData.length);

    const derSig = decodeBase64Url(params.signature);
    const rawSig = derToRawP256(derSig);
    const spki = decodeBase64Url(params.publicKeySpki);
    const publicKey = await crypto.subtle.importKey(
      "spki",
      spki,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
    const valid = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      publicKey,
      rawSig,
      signedData,
    );
    if (!valid) return { valid: false, signCount, reason: "signature_invalid" };
    const keyFingerprint = await computeKeyFingerprint(params.publicKeySpki);
    return { valid: true, signCount, keyFingerprint };
  } catch (error) {
    return {
      valid: false,
      signCount: 0,
      reason: error instanceof Error ? error.message : "verification_failed",
    };
  }
}

export async function verifyPasskeySignatureEvidence(params: {
  evidence: PasskeySignatureEvidence | null | undefined;
  id: string;
  manifestSha256: string;
  chunksRootSha256: string;
  chunkCount: number;
  cipherBytes: number;
  ttlSeconds: TtlSeconds;
  burnAfterRead: boolean;
  hasPassphrase: boolean;
  expiresAt: number;
  expectedOrigin: string;
}): Promise<PasskeyVerificationResult> {
  const { evidence } = params;
  if (!evidence) {
    return { signed: false, verified: false };
  }
  try {
    const url = new URL(params.expectedOrigin);
    if (
      evidence.version !== 2 ||
      evidence.manifestSha256 !== params.manifestSha256 ||
      evidence.chunksRootSha256 !== params.chunksRootSha256
    ) {
      return { signed: true, verified: false, reason: "digest_mismatch" };
    }
    const payload = buildApprovalSigningPayload({
      id: params.id,
      manifestSha256: params.manifestSha256,
      chunksRootSha256: params.chunksRootSha256,
      chunkCount: params.chunkCount,
      cipherBytes: params.cipherBytes,
      ttlSeconds: params.ttlSeconds,
      burnAfterRead: params.burnAfterRead,
      hasPassphrase: params.hasPassphrase,
      expiresAt: params.expiresAt,
      approvalNonce: evidence.approvalNonce,
    });
    const expectedChallenge = await computeApprovalChallenge(payload);
    const verified = await verifyWebAuthnAssertion({
      authenticatorData: evidence.authenticatorData,
      clientDataJSON: evidence.clientDataJSON,
      signature: evidence.signature,
      publicKeySpki: evidence.publicKeySpki,
      expectedChallenge,
      expectedOrigin: url.origin,
      expectedRpId: url.hostname,
    });
    if (!verified.valid || verified.keyFingerprint !== evidence.keyFingerprint) {
      return {
        signed: true,
        verified: false,
        reason: verified.reason ?? "fingerprint_mismatch",
      };
    }
    return {
      signed: true,
      verified: true,
      keyFingerprint: verified.keyFingerprint,
      label: evidence.label,
      signedAt: evidence.signedAt,
    };
  } catch {
    return { signed: true, verified: false, reason: "verification_failed" };
  }
}
