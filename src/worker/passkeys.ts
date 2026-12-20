import type {
  ApprovalRecord,
  ApprovalSigningPayload,
  PasskeySignatureEvidence,
  TtlSeconds,
} from "../shared/protocol";
import {
  buildApprovalSigningPayload,
  computeApprovalChallenge,
  verifyWebAuthnAssertion,
  verifyWebAuthnRegistration,
} from "../shared/webauthn";
import {
  appOrigin,
  decodeBase64url,
  encodeBase64url,
  HttpError,
  notFound,
  rateIdentity,
} from "./security";
import { authorized, reclaimTransferNow, type TransferRow } from "./storage";

const CHALLENGE_TTL_MS = 5 * 60 * 1000;
const PASSKEY_IP_REG_LIMIT = 15;
const PASSKEY_DAY_REG_LIMIT = 100;

interface PasskeyRow {
  credential_id: string;
  user_handle: string;
  label: string;
  public_key_spki: string;
  key_fingerprint: string;
  sign_count: number;
  transports: string;
  created_at: number;
}

interface ChallengeRow {
  id: string;
  challenge: string;
  purpose: "register" | "approve";
  transfer_id: string | null;
  user_handle: string | null;
  label: string | null;
  payload_json: string | null;
  expires_at: number;
  consumed_at: number | null;
}

function sanitizeLabel(input: unknown): string {
  if (typeof input === "string") {
    const cleaned = [...input.trim()]
      .filter((ch) => {
        const code = ch.charCodeAt(0);
        return code >= 32 && code !== 127;
      })
      .join("")
      .slice(0, 40);
    if (cleaned.length > 0) return cleaned;
  }
  const suffix = Array.from(crypto.getRandomValues(new Uint8Array(4)), (b) =>
    b.toString(16).padStart(2, "0").toUpperCase(),
  ).join("");
  return `send-${suffix}`;
}

export async function createRegisterOptions(
  request: Request,
  env: Env,
  body: Record<string, unknown>,
): Promise<Response> {
  const now = Date.now();
  const origin = appOrigin(env);
  const rate = await rateIdentity(request, env, now, "pk");
  // Guard passkey registration rate limits atomically in SQL (no read-then-write race).
  const ipBump = await env.DB.prepare(
    `INSERT INTO rate_limits (key, count, expires_at)
     SELECT ?, 1, ?
     WHERE COALESCE((SELECT count FROM rate_limits WHERE key = ?), 0) < ?
       AND COALESCE((SELECT count FROM rate_limits WHERE key = ?), 0) < ?
     ON CONFLICT(key) DO UPDATE SET count = count + 1
     WHERE rate_limits.count < ?
       AND COALESCE((SELECT count FROM rate_limits WHERE key = ?), 0) < ?`,
  )
    .bind(
      rate.ipKey,
      rate.ipExpires,
      rate.ipKey,
      PASSKEY_IP_REG_LIMIT,
      rate.dayKey,
      PASSKEY_DAY_REG_LIMIT,
      PASSKEY_IP_REG_LIMIT,
      rate.dayKey,
      PASSKEY_DAY_REG_LIMIT,
    )
    .run();
  if (ipBump.meta.changes !== 1) {
    throw new HttpError(429, "limit_reached");
  }
  const dayBump = await env.DB.prepare(
    `INSERT INTO rate_limits (key, count, expires_at)
     SELECT ?, 1, ?
     WHERE COALESCE((SELECT count FROM rate_limits WHERE key = ?), 0) < ?
     ON CONFLICT(key) DO UPDATE SET count = count + 1
     WHERE rate_limits.count < ?`,
  )
    .bind(rate.dayKey, rate.dayExpires, rate.dayKey, PASSKEY_DAY_REG_LIMIT, PASSKEY_DAY_REG_LIMIT)
    .run();
  if (dayBump.meta.changes !== 1) {
    throw new HttpError(429, "limit_reached");
  }

  const challengeId = encodeBase64url(crypto.getRandomValues(new Uint8Array(16)));
  const challenge = encodeBase64url(crypto.getRandomValues(new Uint8Array(32)));
  const userHandle = encodeBase64url(crypto.getRandomValues(new Uint8Array(32)));
  const label = sanitizeLabel(body.label);

  await env.DB.prepare(
    `INSERT INTO webauthn_challenges
      (id, challenge, purpose, user_handle, label, created_at, expires_at)
     VALUES (?, ?, 'register', ?, ?, ?, ?)`,
  )
    .bind(challengeId, challenge, userHandle, label, now, now + CHALLENGE_TTL_MS)
    .run();

  return Response.json({
    challengeId,
    options: {
      challenge,
      rp: { id: origin.hostname, name: "send." },
      user: {
        id: userHandle,
        name: label,
        displayName: label,
      },
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      authenticatorSelection: {
        residentKey: "required",
        userVerification: "required",
      },
      attestation: "none",
      timeout: 60_000,
    },
  });
}

export async function verifyRegister(env: Env, body: Record<string, unknown>): Promise<Response> {
  const challengeId = body.challengeId;
  const response = body.response as Record<string, unknown> | undefined;
  if (
    typeof challengeId !== "string" ||
    !decodeBase64url(challengeId, 16) ||
    !response ||
    typeof response !== "object" ||
    Array.isArray(response)
  ) {
    throw new HttpError(400, "invalid_request");
  }
  const inner = response.response as Record<string, unknown> | undefined;
  if (
    typeof response.id !== "string" ||
    typeof response.rawId !== "string" ||
    response.type !== "public-key" ||
    !inner ||
    typeof inner !== "object" ||
    typeof inner.clientDataJSON !== "string" ||
    typeof inner.attestationObject !== "string"
  ) {
    throw new HttpError(400, "invalid_request");
  }

  const now = Date.now();
  const consumed = await env.DB.prepare(
    `UPDATE webauthn_challenges SET consumed_at = ?
     WHERE id = ? AND purpose = 'register' AND consumed_at IS NULL AND expires_at > ?
     RETURNING id, challenge, purpose, user_handle, label, expires_at, consumed_at`,
  )
    .bind(now, challengeId, now)
    .first<ChallengeRow>();
  if (!consumed?.user_handle || !consumed.label) {
    throw new HttpError(400, "invalid_challenge");
  }

  const origin = appOrigin(env);
  let verified: Awaited<ReturnType<typeof verifyWebAuthnRegistration>>;
  try {
    verified = await verifyWebAuthnRegistration({
      credentialId: response.id,
      rawId: response.rawId,
      clientDataJSON: inner.clientDataJSON,
      attestationObject: inner.attestationObject,
      expectedChallenge: consumed.challenge,
      expectedOrigin: origin.origin,
      expectedRpId: origin.hostname,
    });
  } catch {
    throw new HttpError(400, "invalid_webauthn");
  }

  const transports = Array.isArray(inner.transports)
    ? inner.transports
        .filter((t): t is string => typeof t === "string" && t.length <= 32)
        .slice(0, 8)
    : [];

  const inserted = await env.DB.prepare(
    `INSERT OR IGNORE INTO passkeys
      (credential_id, user_handle, label, public_key_spki, key_fingerprint, sign_count, transports, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
  )
    .bind(
      verified.credentialId,
      consumed.user_handle,
      consumed.label,
      verified.publicKeySpki,
      verified.keyFingerprint,
      verified.signCount,
      JSON.stringify(transports),
      now,
    )
    .run();
  if (inserted.meta.changes !== 1) {
    throw new HttpError(409, "conflict");
  }

  return Response.json(
    {
      credentialId: verified.credentialId,
      label: consumed.label,
      keyFingerprint: verified.keyFingerprint,
      createdAt: now,
    },
    { status: 201 },
  );
}

export function approvalRecord(row: TransferRow): ApprovalRecord {
  return {
    id: row.id,
    state: "pending_approval",
    encryptedManifest: row.encrypted_manifest,
    manifestSha256: row.manifest_sha256,
    chunksRootSha256: row.chunks_root_sha256,
    cipherBytes: row.cipher_bytes,
    chunkCount: row.chunk_count,
    ttlSeconds: row.ttl_seconds as TtlSeconds,
    burnAfterRead: row.burn_after_read === 1,
    passphraseSalt: row.passphrase_salt,
    passphraseIterations: row.passphrase_iterations,
    expiresAt: row.expires_at,
    approvalExpiresAt: row.approval_expires_at ?? row.expires_at,
  };
}

export async function readApprovalChunk(
  request: Request,
  env: Env,
  row: TransferRow,
  index: number,
): Promise<Response> {
  if (index >= row.chunk_count) throw notFound();
  const chunk = await env.DB.prepare(
    "SELECT object_key, bytes FROM chunks WHERE transfer_id = ? AND chunk_index = ? AND state = 'stored'",
  )
    .bind(row.id, index)
    .first<{ object_key: string; bytes: number }>();
  if (!chunk) throw notFound();
  const object = await env.CIPHERTEXT.get(chunk.object_key);
  await authorized(request, env, row.id, "approve");
  if (!object || object.size !== chunk.bytes) throw notFound();
  return new Response(object.body, {
    headers: { "Content-Type": "application/octet-stream", "Content-Length": String(chunk.bytes) },
  });
}

export async function createApprovalOptions(
  request: Request,
  env: Env,
  id: string,
): Promise<Response> {
  const row = await authorized(request, env, id, "approve");
  const origin = appOrigin(env);
  const now = Date.now();
  const challengeId = encodeBase64url(crypto.getRandomValues(new Uint8Array(16)));
  const approvalNonce = encodeBase64url(crypto.getRandomValues(new Uint8Array(16)));
  const signingPayload = buildApprovalSigningPayload({
    id: row.id,
    manifestSha256: row.manifest_sha256,
    chunksRootSha256: row.chunks_root_sha256,
    chunkCount: row.chunk_count,
    cipherBytes: row.cipher_bytes,
    ttlSeconds: row.ttl_seconds as TtlSeconds,
    burnAfterRead: row.burn_after_read === 1,
    hasPassphrase: row.passphrase_salt !== null,
    expiresAt: row.expires_at,
    approvalNonce,
  });
  const challenge = await computeApprovalChallenge(signingPayload);
  const expiresAt = Math.min(row.approval_expires_at ?? row.expires_at, now + CHALLENGE_TTL_MS);

  await env.DB.prepare(
    `INSERT INTO webauthn_challenges
      (id, challenge, purpose, transfer_id, payload_json, created_at, expires_at)
     VALUES (?, ?, 'approve', ?, ?, ?, ?)`,
  )
    .bind(challengeId, challenge, row.id, JSON.stringify(signingPayload), now, expiresAt)
    .run();

  return Response.json({
    challengeId,
    signingPayload,
    options: {
      challenge,
      rpId: origin.hostname,
      userVerification: "required",
      allowCredentials: [],
      timeout: 60_000,
    },
  });
}

export async function verifyApproval(
  request: Request,
  env: Env,
  id: string,
  body: Record<string, unknown>,
): Promise<Response> {
  const row = await authorized(request, env, id, "approve");
  const challengeId = body.challengeId;
  const response = body.response as Record<string, unknown> | undefined;
  const inner = response?.response as Record<string, unknown> | undefined;
  if (
    typeof challengeId !== "string" ||
    !decodeBase64url(challengeId, 16) ||
    !response ||
    typeof response !== "object" ||
    typeof response.id !== "string" ||
    response.type !== "public-key" ||
    !inner ||
    typeof inner !== "object" ||
    typeof inner.authenticatorData !== "string" ||
    typeof inner.clientDataJSON !== "string" ||
    typeof inner.signature !== "string"
  ) {
    throw new HttpError(400, "invalid_request");
  }

  const now = Date.now();
  const consumed = await env.DB.prepare(
    `UPDATE webauthn_challenges SET consumed_at = ?
     WHERE id = ? AND purpose = 'approve' AND transfer_id = ? AND consumed_at IS NULL AND expires_at > ?
     RETURNING id, challenge, purpose, transfer_id, payload_json, expires_at, consumed_at`,
  )
    .bind(now, challengeId, row.id, now)
    .first<ChallengeRow>();
  if (!consumed?.payload_json) {
    throw new HttpError(400, "invalid_challenge");
  }

  const passkey = await env.DB.prepare("SELECT * FROM passkeys WHERE credential_id = ?")
    .bind(response.id)
    .first<PasskeyRow>();
  if (!passkey) {
    throw new HttpError(400, "unknown_passkey");
  }

  const origin = appOrigin(env);
  const assertion = await verifyWebAuthnAssertion({
    authenticatorData: inner.authenticatorData,
    clientDataJSON: inner.clientDataJSON,
    signature: inner.signature,
    publicKeySpki: passkey.public_key_spki,
    expectedChallenge: consumed.challenge,
    expectedOrigin: origin.origin,
    expectedRpId: origin.hostname,
  });
  if (!assertion.valid) {
    throw new HttpError(400, "invalid_signature");
  }
  // Enforce monotonic counter when authenticator reports non-zero counters.
  if (passkey.sign_count > 0 && assertion.signCount <= passkey.sign_count) {
    throw new HttpError(400, "invalid_counter");
  }

  const payload = JSON.parse(consumed.payload_json) as ApprovalSigningPayload;
  const evidence: PasskeySignatureEvidence = {
    version: 2,
    credentialId: passkey.credential_id,
    publicKeySpki: passkey.public_key_spki,
    keyFingerprint: passkey.key_fingerprint,
    label: passkey.label,
    signedAt: now,
    approvalNonce: payload.approvalNonce,
    manifestSha256: row.manifest_sha256,
    chunksRootSha256: row.chunks_root_sha256,
    authenticatorData: inner.authenticatorData,
    clientDataJSON: inner.clientDataJSON,
    signature: inner.signature,
  };

  // Atomic guarded transition from pending_approval to ready.
  const promoted = await env.DB.prepare(
    `UPDATE transfers
     SET state = 'ready', approval_state = 'approved', signature_json = ?, approved_at = ?
     WHERE id = ? AND state = 'uploading' AND approval_state = 'pending'
       AND upload_completed_at IS NOT NULL
       AND approval_expires_at > ? AND expires_at > ?`,
  )
    .bind(JSON.stringify(evidence), now, row.id, now, now)
    .run();
  if (promoted.meta.changes !== 1) {
    throw new HttpError(409, "conflict");
  }

  if (assertion.signCount > passkey.sign_count) {
    await env.DB.prepare(
      "UPDATE passkeys SET sign_count = ? WHERE credential_id = ? AND sign_count < ?",
    )
      .bind(assertion.signCount, passkey.credential_id, assertion.signCount)
      .run();
  }

  return Response.json({
    id: row.id,
    state: "ready",
    expiresAt: row.expires_at,
    signature: evidence,
  });
}

export async function rejectApproval(request: Request, env: Env, id: string): Promise<Response> {
  const row = await authorized(request, env, id, "approve");
  const now = Date.now();
  await env.DB.prepare(
    `UPDATE transfers SET state = 'revoked', approval_state = 'rejected', cleanup_at = ?
     WHERE id = ? AND state = 'uploading' AND approval_state = 'pending'`,
  )
    .bind(now, row.id)
    .run();
  // Immediately physically replace R2 chunks with permanent 0-byte fences and release quota.
  await reclaimTransferNow(env, row.id, now, true);
  return Response.json({ id: row.id, state: "revoked" });
}
