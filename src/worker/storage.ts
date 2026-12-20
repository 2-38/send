import {
  APPROVAL_DEFAULT_TTL_SECONDS,
  CHUNK_BYTES,
  type CreateRequest,
  ENVELOPE_OVERHEAD,
  type ManageRecord,
  type PasskeySignatureEvidence,
  type TransferRecord,
  type TransferState,
  type TtlSeconds,
} from "../shared/protocol";
import { computeChunksRootSha256, sha256Base64Url } from "../shared/webauthn";
import {
  boundedBody,
  capabilityHash,
  claimHeaderHash,
  decodeBase64url,
  encodeBase64url,
  HttpError,
  hashMatches,
  notFound,
  positiveInteger,
  rateIdentity,
  requireType,
} from "./security";

export interface TransferRow {
  id: string;
  read_token_hash: string;
  manage_token_hash: string;
  encrypted_manifest: string;
  cipher_bytes: number;
  chunk_count: number;
  expires_at: number;
  upload_deadline: number;
  state: "uploading" | "ready" | "revoked";
  reserved_bytes: number;
  // v2 columns
  protocol_version: number;
  ttl_seconds: number;
  burn_after_read: number;
  burn_claimed_at: number | null;
  burn_claim_hash: string | null;
  burn_claim_expires: number | null;
  passphrase_salt: string | null;
  passphrase_iterations: number | null;
  manifest_sha256: string;
  chunks_root_sha256: string;
  upload_completed_at: number | null;
  approval_state: "none" | "pending" | "approved" | "rejected";
  approval_token_hash: string | null;
  approval_expires_at: number | null;
  approved_at: number | null;
  signature_json: string | null;
}

interface ChunkRow {
  transfer_id: string;
  chunk_index: number;
  object_key: string;
  state: "writing" | "stored" | "failed" | "fencing";
  bytes: number;
  sha256: string;
}

export function logicalState(row: TransferRow): TransferState {
  if (
    row.state === "uploading" &&
    row.approval_state === "pending" &&
    row.upload_completed_at !== null
  ) {
    return "pending_approval";
  }
  return row.state;
}

export function parseSignature(row: TransferRow): PasskeySignatureEvidence | null {
  if (!row.signature_json) return null;
  try {
    return JSON.parse(row.signature_json) as PasskeySignatureEvidence;
  } catch {
    return null;
  }
}

export async function authorized(
  request: Request,
  env: Env,
  id: string,
  action: "read" | "read_chunk" | "manage" | "upload" | "delete" | "approve",
): Promise<TransferRow> {
  const tokenHash = await capabilityHash(request);
  const row = await env.DB.prepare("SELECT * FROM transfers WHERE id = ?")
    .bind(id)
    .first<TransferRow>();
  if (!row) throw notFound();

  const expectedHash =
    action === "read" || action === "read_chunk"
      ? row.read_token_hash
      : action === "approve"
        ? row.approval_token_hash
        : row.manage_token_hash;
  if (!expectedHash || !hashMatches(tokenHash, expectedHash)) throw notFound();

  const now = Date.now();
  if (action === "delete") return row;
  if (action === "manage" && row.state === "revoked") return row;
  if (action === "approve") {
    if (
      row.state !== "uploading" ||
      row.approval_state !== "pending" ||
      row.upload_completed_at === null ||
      row.expires_at <= now ||
      row.approval_expires_at === null ||
      row.approval_expires_at <= now
    ) {
      throw notFound();
    }
    return row;
  }
  if (
    row.state === "revoked" ||
    row.expires_at <= now ||
    (row.state === "uploading" && row.upload_deadline <= now) ||
    (row.state === "uploading" &&
      row.approval_state === "pending" &&
      row.approval_expires_at !== null &&
      row.approval_expires_at <= now) ||
    ((action === "read" || action === "read_chunk") && row.state !== "ready")
  )
    throw notFound();

  if (row.burn_after_read === 1) {
    if (action === "read" && row.burn_claimed_at !== null) {
      throw notFound();
    }
    if (action === "read_chunk") {
      if (
        row.burn_claimed_at === null ||
        !row.burn_claim_hash ||
        row.burn_claim_expires === null ||
        row.burn_claim_expires <= now
      ) {
        throw notFound();
      }
      const actualClaimHash = await claimHeaderHash(request);
      if (!hashMatches(actualClaimHash, row.burn_claim_hash)) {
        throw notFound();
      }
    }
  }
  return row;
}

export async function createTransfer(
  request: Request,
  env: Env,
  value: CreateRequest,
): Promise<{
  id: string;
  expiresAt: number;
  approvalExpiresAt?: number;
  manifestSha256?: string;
}> {
  const now = Date.now();
  const limits = {
    bytes: positiveInteger(env.GLOBAL_BYTE_CAP),
    ip: positiveInteger(env.IP_CREATE_LIMIT),
    day: positiveInteger(env.GLOBAL_CREATE_LIMIT),
  };
  const rate = await rateIdentity(request, env, now);
  const expiresAt = now + value.ttlSeconds * 1000;
  const isV2 = value.version === 2;
  const manifestBytes = decodeBase64url(value.encryptedManifest);
  if (!manifestBytes) throw new HttpError(400, "invalid_request");
  const manifestSha256 = await sha256Base64Url(manifestBytes);
  const burnAfterRead = isV2 && value.burnAfterRead ? 1 : 0;
  const requireApproval = isV2 && value.requireApproval === true;
  const approvalState = requireApproval ? "pending" : "none";
  const approvalTtlMs = (value.approvalTtlSeconds ?? APPROVAL_DEFAULT_TTL_SECONDS) * 1000;
  const approvalExpiresAt = requireApproval ? Math.min(expiresAt, now + approvalTtlMs) : null;

  // One guarded statement, including AFTER INSERT counters, is the quota/rate transaction.
  const insert = await env.DB.prepare(`INSERT INTO transfers
    (id, read_token_hash, manage_token_hash, encrypted_manifest, cipher_bytes, chunk_count, created_at, expires_at, upload_deadline, reserved_bytes, create_ip_key, create_day_key, ip_rate_expires, day_rate_expires, protocol_version, ttl_seconds, burn_after_read, passphrase_salt, passphrase_iterations, manifest_sha256, approval_state, approval_token_hash, approval_expires_at)
    SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
    WHERE (SELECT reserved_bytes FROM storage_quota WHERE singleton = 1) <= ? - ?
      AND COALESCE((SELECT count FROM rate_limits WHERE key = ?), 0) < ?
      AND COALESCE((SELECT count FROM rate_limits WHERE key = ?), 0) < ?
      AND NOT EXISTS (SELECT 1 FROM transfers WHERE id = ?)`)
    .bind(
      value.id,
      value.readTokenHash,
      value.manageTokenHash,
      value.encryptedManifest,
      value.cipherBytes,
      value.chunkCount,
      now,
      expiresAt,
      Math.min(expiresAt, now + 86_400_000),
      value.cipherBytes,
      rate.ipKey,
      rate.dayKey,
      rate.ipExpires,
      rate.dayExpires,
      isV2 ? 2 : 1,
      value.ttlSeconds,
      burnAfterRead,
      value.passphraseSalt ?? null,
      value.passphraseIterations ?? null,
      manifestSha256,
      approvalState,
      value.approvalTokenHash ?? null,
      approvalExpiresAt,
      limits.bytes,
      value.cipherBytes,
      rate.ipKey,
      limits.ip,
      rate.dayKey,
      limits.day,
      value.id,
    )
    .run();
  if (insert.meta.changes === 0) {
    if (await env.DB.prepare("SELECT id FROM transfers WHERE id = ?").bind(value.id).first())
      throw new HttpError(409, "conflict");
    throw new HttpError(429, "limit_reached");
  }
  if (!isV2) {
    return { id: value.id, expiresAt };
  }
  return {
    id: value.id,
    expiresAt,
    ...(approvalExpiresAt !== null ? { approvalExpiresAt } : {}),
    manifestSha256,
  };
}

export function transferRecord(row: TransferRow): TransferRecord {
  const base: TransferRecord = {
    id: row.id,
    encryptedManifest: row.encrypted_manifest,
    cipherBytes: row.cipher_bytes,
    chunkCount: row.chunk_count,
    expiresAt: row.expires_at,
  };
  if (row.protocol_version !== 2) return base;
  return {
    ...base,
    version: 2,
    ttlSeconds: row.ttl_seconds as TtlSeconds,
    burnAfterRead: row.burn_after_read === 1,
    passphraseSalt: row.passphrase_salt,
    passphraseIterations: row.passphrase_iterations,
    manifestSha256: row.manifest_sha256,
    chunksRootSha256: row.chunks_root_sha256,
    signature: parseSignature(row),
  };
}

export async function manageRecord(env: Env, row: TransferRow): Promise<ManageRecord> {
  const stored = await env.DB.prepare(
    "SELECT COUNT(*) AS count FROM chunks WHERE transfer_id = ? AND state = 'stored'",
  )
    .bind(row.id)
    .first<{ count: number }>();
  const base: ManageRecord = {
    id: row.id,
    state: logicalState(row),
    chunkCount: row.chunk_count,
    uploadedChunks: stored?.count ?? 0,
    expiresAt: row.expires_at,
  };
  if (row.protocol_version !== 2) return base;
  const sig = parseSignature(row);
  return {
    ...base,
    burnAfterRead: row.burn_after_read === 1,
    hasPassphrase: row.passphrase_salt !== null,
    approvalExpiresAt: row.approval_expires_at,
    approvedAt: row.approved_at,
    signatureSummary: sig
      ? {
          keyFingerprint: sig.keyFingerprint,
          label: sig.label,
          signedAt: sig.signedAt,
        }
      : null,
  };
}

export async function putChunk(
  request: Request,
  env: Env,
  row: TransferRow,
  index: number,
): Promise<void> {
  if (row.state !== "uploading" || row.upload_completed_at !== null)
    throw new HttpError(409, "conflict");
  if (index >= row.chunk_count) throw new HttpError(400, "invalid_chunk");
  requireType(request, "chunk");
  const length =
    index === row.chunk_count - 1
      ? row.cipher_bytes - index * (CHUNK_BYTES + ENVELOPE_OVERHEAD)
      : CHUNK_BYTES + ENVELOPE_OVERHEAD;
  const bytes = await boundedBody(request, length);
  if (bytes.length !== length) throw new HttpError(400, "invalid_chunk");
  const chunkSha256 = await sha256Base64Url(bytes);
  const now = Date.now();
  const key = `${row.id}/${index}/${crypto.randomUUID()}`;
  const claim =
    await env.DB.prepare(`INSERT INTO chunks (transfer_id,chunk_index,object_key,state,bytes,started_at,sha256)
    SELECT id, ?, ?, 'writing', ?, ?, ? FROM transfers
    WHERE id = ? AND state = 'uploading' AND upload_completed_at IS NULL AND expires_at > ? AND upload_deadline > ?
      AND NOT EXISTS (SELECT 1 FROM chunks WHERE transfer_id = ? AND chunk_index = ?)`)
      .bind(index, key, length, now, chunkSha256, row.id, now, now, row.id, index)
      .run();
  if (claim.meta.changes === 0) {
    await authorized(request, env, row.id, "upload");
    throw new HttpError(409, "conflict");
  }
  // Immutable PUTs let revoked GC permanently fence this exact identity.
  // A timeout or caller-side rejection never proves the native PUT has stopped.
  try {
    const stored = await env.CIPHERTEXT.put(key, bytes, {
      onlyIf: new Headers({ "If-None-Match": "*" }),
      httpMetadata: { contentType: "application/octet-stream" },
    });
    if (!stored) throw new Error("immutable_object_exists");
  } catch {
    await env.DB.prepare(
      "UPDATE chunks SET state = 'failed' WHERE object_key = ? AND state = 'writing'",
    )
      .bind(key)
      .run();
    await authorized(request, env, row.id, "upload");
    throw new HttpError(503, "storage_unavailable");
  }
  const settled = Date.now();
  const result = await env.DB.prepare(`UPDATE chunks SET state = CASE WHEN EXISTS
    (SELECT 1 FROM transfers WHERE id = ? AND state = 'uploading' AND upload_completed_at IS NULL AND expires_at > ? AND upload_deadline > ?)
    THEN 'stored' ELSE 'failed' END WHERE object_key = ? AND state = 'writing' RETURNING state`)
    .bind(row.id, settled, settled, key)
    .first<{ state: string }>();
  if (result?.state !== "stored") throw notFound();
}

export async function completeTransfer(
  request: Request,
  env: Env,
  row: TransferRow,
): Promise<{
  id: string;
  expiresAt: number;
  state?: TransferState;
  approvalExpiresAt?: number | null;
  manifestSha256?: string;
  chunksRootSha256?: string;
}> {
  const now = Date.now();
  const storedChunks = await env.DB.prepare(
    "SELECT chunk_index, sha256 FROM chunks WHERE transfer_id = ? AND state = 'stored' ORDER BY chunk_index ASC",
  )
    .bind(row.id)
    .all<{ chunk_index: number; sha256: string }>();

  let chunksRoot = row.chunks_root_sha256;
  if (storedChunks.results.length === row.chunk_count) {
    chunksRoot = await computeChunksRootSha256(storedChunks.results.map((c) => c.sha256));
  }

  if (row.approval_state === "pending") {
    await env.DB.prepare(`UPDATE transfers
      SET upload_completed_at = ?, chunks_root_sha256 = ?
      WHERE id = ? AND state = 'uploading' AND approval_state = 'pending'
        AND upload_completed_at IS NULL
        AND expires_at > ? AND upload_deadline > ?
        AND (approval_expires_at IS NULL OR approval_expires_at > ?)
        AND chunk_count = (SELECT COUNT(*) FROM chunks WHERE transfer_id = ? AND state = 'stored')`)
      .bind(now, chunksRoot, row.id, now, now, now, row.id)
      .run();
    const fresh = await authorized(request, env, row.id, "upload");
    if (logicalState(fresh) !== "pending_approval" && fresh.state !== "ready") {
      throw new HttpError(409, "incomplete");
    }
    return {
      id: fresh.id,
      expiresAt: fresh.expires_at,
      state: logicalState(fresh),
      approvalExpiresAt: fresh.approval_expires_at,
      manifestSha256: fresh.manifest_sha256,
      chunksRootSha256: fresh.chunks_root_sha256,
    };
  }

  await env.DB.prepare(`UPDATE transfers SET state = 'ready', upload_completed_at = ?, chunks_root_sha256 = ?
    WHERE id = ? AND state = 'uploading' AND approval_state = 'none'
    AND expires_at > ? AND upload_deadline > ? AND chunk_count =
    (SELECT COUNT(*) FROM chunks WHERE transfer_id = ? AND state = 'stored')`)
    .bind(now, chunksRoot, row.id, now, now, row.id)
    .run();
  const fresh = await authorized(request, env, row.id, "upload");
  if (fresh.state !== "ready") throw new HttpError(409, "incomplete");
  if (fresh.protocol_version !== 2) {
    return { id: fresh.id, expiresAt: fresh.expires_at };
  }
  return {
    id: fresh.id,
    expiresAt: fresh.expires_at,
    state: "ready",
    manifestSha256: fresh.manifest_sha256,
    chunksRootSha256: fresh.chunks_root_sha256,
  };
}

export async function claimBurn(
  request: Request,
  env: Env,
  id: string,
): Promise<{ claimToken: string; expiresAt: number }> {
  const row = await authorized(request, env, id, "read");
  if (row.burn_after_read !== 1) throw notFound();
  const now = Date.now();
  const claimBytes = crypto.getRandomValues(new Uint8Array(32));
  const claimToken = encodeBase64url(claimBytes);
  const claimHash = await sha256Base64Url(claimBytes);
  // Claim lease lasts up to 30 minutes or transfer expiry (whichever comes first) so multi-chunk downloads finish.
  const claimExpires = Math.min(row.expires_at, now + 1_800_000);
  const updated = await env.DB.prepare(`UPDATE transfers
    SET burn_claimed_at = ?, burn_claim_hash = ?, burn_claim_expires = ?
    WHERE id = ? AND state = 'ready' AND expires_at > ?
      AND burn_after_read = 1 AND burn_claimed_at IS NULL`)
    .bind(now, claimHash, claimExpires, row.id, now)
    .run();
  if (updated.meta.changes !== 1) throw notFound();
  return { claimToken, expiresAt: claimExpires };
}

export async function completeBurn(
  request: Request,
  env: Env,
  id: string,
  ctx?: ExecutionContext,
): Promise<void> {
  const row = await authorized(request, env, id, "read_chunk");
  if (row.burn_after_read !== 1) throw notFound();
  await env.DB.prepare(
    "UPDATE transfers SET state = 'revoked' WHERE id = ? AND state = 'ready' AND burn_after_read = 1",
  )
    .bind(row.id)
    .run();
  if (ctx) {
    ctx.waitUntil(reclaimTransferNow(env, row.id, Date.now(), true));
  } else {
    await reclaimTransferNow(env, row.id, Date.now(), true);
  }
}

export async function readChunk(
  request: Request,
  env: Env,
  row: TransferRow,
  index: number,
  ctx?: ExecutionContext,
): Promise<Response> {
  if (index >= row.chunk_count) throw notFound();
  const chunk = await env.DB.prepare(
    "SELECT * FROM chunks WHERE transfer_id = ? AND chunk_index = ? AND state = 'stored'",
  )
    .bind(row.id, index)
    .first<ChunkRow>();
  if (!chunk) throw notFound();
  const object = await env.CIPHERTEXT.get(chunk.object_key);
  // Recheck after R2 I/O. Do not send data whose authority was revoked while awaiting storage.
  await authorized(request, env, row.id, "read_chunk");
  if (!object || object.size !== chunk.bytes) throw notFound();

  if (row.burn_after_read === 1 && index === row.chunk_count - 1) {
    // Buffer the final chunk (at most 4MiB + 28B) before revoking and fencing R2 so
    // the legitimate first reader receives 100% of bytes and no second read can succeed.
    const body = await object.arrayBuffer();
    if (body.byteLength !== chunk.bytes) throw notFound();
    const burned = await env.DB.prepare(
      "UPDATE transfers SET state = 'revoked' WHERE id = ? AND state = 'ready' AND burn_after_read = 1",
    )
      .bind(row.id)
      .run();
    if (burned.meta.changes !== 1) throw notFound();
    if (ctx) {
      ctx.waitUntil(reclaimTransferNow(env, row.id, Date.now(), true));
    }
    return new Response(body, {
      headers: {
        "Content-Type": "application/octet-stream",
        "Content-Length": String(chunk.bytes),
      },
    });
  }

  return new Response(object.body, {
    headers: { "Content-Type": "application/octet-stream", "Content-Length": String(chunk.bytes) },
  });
}

export async function revoke(env: Env, id: string): Promise<void> {
  await env.DB.prepare("UPDATE transfers SET state = 'revoked' WHERE id = ? AND state != 'revoked'")
    .bind(id)
    .run();
}

function isLeaseFence(object: R2Object | null): boolean {
  return object?.size === 0 && object.customMetadata?.sendLeaseFence === "1";
}

async function reclaimChunk(
  env: Env,
  chunk: ChunkRow,
  now: number,
  forceFence = false,
): Promise<void> {
  // This durable, one-way claim is before any R2 I/O. Both writing and failed
  // may have an unsettled native PUT; only stored proves a successful settlement.
  // For burn-after-read and rejected approval transfers, stored chunks are also
  // replaced with a permanent zero-byte fence so ciphertext is erased and key reuse is impossible.
  const claim = await env.DB.prepare(`UPDATE chunks SET cleanup_at = ?,
    state = CASE WHEN state IN ('writing', 'failed') OR ? = 1 THEN 'fencing' ELSE state END
    WHERE object_key = ? AND state = ?
      AND EXISTS (SELECT 1 FROM transfers WHERE id = ? AND state = 'revoked') RETURNING state`)
    .bind(now, forceFence ? 1 : 0, chunk.object_key, chunk.state, chunk.transfer_id)
    .first<{ state: ChunkRow["state"] }>();
  if (!claim) return;
  chunk.state = claim.state;
  const object = await env.CIPHERTEXT.head(chunk.object_key);
  if (chunk.state === "fencing") {
    if (!isLeaseFence(object)) {
      // R2 conditional PUT is the linearization point: either the outstanding
      // immutable writer wins and we retry, or the permanent fence wins and blocks it.
      const fence = await env.CIPHERTEXT.put(chunk.object_key, new Uint8Array(0), {
        onlyIf: object ? { etagMatches: object.etag } : new Headers({ "If-None-Match": "*" }),
        customMetadata: { sendLeaseFence: "1" },
      });
      if (!isLeaseFence(fence)) return;
      if (!isLeaseFence(await env.CIPHERTEXT.head(chunk.object_key))) return;
    }
  } else if (object?.customMetadata?.sendLeaseFence === "1") {
    // No GC path may delete a fence, even if a legacy/failed lease references it.
    if (!isLeaseFence(object)) return;
  } else {
    await env.CIPHERTEXT.delete(chunk.object_key);
    if (await env.CIPHERTEXT.head(chunk.object_key)) return;
  }
  await env.DB.prepare(`DELETE FROM chunks WHERE object_key = ? AND state = ?
    AND EXISTS (SELECT 1 FROM transfers WHERE id = ? AND state = 'revoked')`)
    .bind(chunk.object_key, chunk.state, chunk.transfer_id)
    .run();
}

export async function reclaimTransferNow(
  env: Env,
  id: string,
  now = Date.now(),
  forceFence = true,
): Promise<void> {
  const chunks = await env.DB.prepare(
    "SELECT * FROM chunks WHERE transfer_id = ? ORDER BY cleanup_at, chunk_index LIMIT 64",
  )
    .bind(id)
    .all<ChunkRow>();
  for (const chunk of chunks.results) {
    try {
      await reclaimChunk(env, chunk, now, forceFence);
    } catch {
      // Retain exact object identity and reservation for scheduled GC drain.
    }
  }
  await env.DB.prepare(`UPDATE transfers SET reserved_bytes = 0, encrypted_manifest = '', create_ip_key = '', create_day_key = ''
    WHERE id = ? AND state = 'revoked' AND reserved_bytes > 0 AND NOT EXISTS (SELECT 1 FROM chunks WHERE transfer_id = ?)`)
    .bind(id, id)
    .run();
}

// Bounded, retryable cleanup. Revoked writing/failed identities (and burn-after-read /
// rejected approval chunks) become permanent zero-byte fences, NEVER deleted; normal
// stored payloads have proven PUT settlement and can be deleted instead.
// Tombstone IDs are never reusable; reservation release is guarded and monotonic.
export async function cleanup(env: Env, now = Date.now()): Promise<void> {
  const candidates =
    await env.DB.prepare(`SELECT id, burn_after_read, approval_state FROM transfers WHERE reserved_bytes > 0
    AND (
      state = 'revoked'
      OR expires_at <= ?
      OR (state = 'uploading' AND upload_deadline <= ?)
      OR (approval_state = 'pending' AND approval_expires_at IS NOT NULL AND approval_expires_at <= ?)
      OR (burn_after_read = 1 AND burn_claimed_at IS NOT NULL AND burn_claim_expires IS NOT NULL AND burn_claim_expires <= ?)
    )
    ORDER BY cleanup_at, created_at, id LIMIT 20`)
      .bind(now, now, now, now)
      .all<{ id: string; burn_after_read: number; approval_state: string }>();
  let remaining = 64;
  for (const candidate of candidates.results) {
    if (remaining === 0) break;
    const { id } = candidate;
    const forceFence = candidate.burn_after_read === 1 || candidate.approval_state === "rejected";
    const mark =
      await env.DB.prepare(`UPDATE transfers SET state = 'revoked', cleanup_at = ? WHERE id = ? AND reserved_bytes > 0
      AND (
        state = 'revoked'
        OR expires_at <= ?
        OR (state = 'uploading' AND upload_deadline <= ?)
        OR (approval_state = 'pending' AND approval_expires_at IS NOT NULL AND approval_expires_at <= ?)
        OR (burn_after_read = 1 AND burn_claimed_at IS NOT NULL AND burn_claim_expires IS NOT NULL AND burn_claim_expires <= ?)
      )`)
        .bind(now, id, now, now, now, now)
        .run();
    if (!mark.meta.changes) continue;
    const chunks = await env.DB.prepare(
      "SELECT * FROM chunks WHERE transfer_id = ? ORDER BY cleanup_at, chunk_index LIMIT ?",
    )
      .bind(id, remaining)
      .all<ChunkRow>();
    for (const chunk of chunks.results) {
      remaining--;
      try {
        await reclaimChunk(env, chunk, now, forceFence);
      } catch {
        // Retain the exact object identity and full reservation for a later drain.
      }
    }
    await env.DB.prepare(`UPDATE transfers SET reserved_bytes = 0, encrypted_manifest = '', create_ip_key = '', create_day_key = ''
      WHERE id = ? AND state = 'revoked' AND reserved_bytes > 0 AND NOT EXISTS (SELECT 1 FROM chunks WHERE transfer_id = ?)`)
      .bind(id, id)
      .run();
  }
  await env.DB.prepare(
    "DELETE FROM rate_limits WHERE key IN (SELECT key FROM rate_limits WHERE expires_at <= ? ORDER BY expires_at LIMIT 200)",
  )
    .bind(now)
    .run();
  await env.DB.prepare(
    "DELETE FROM webauthn_challenges WHERE id IN (SELECT id FROM webauthn_challenges WHERE expires_at <= ? ORDER BY expires_at LIMIT 200)",
  )
    .bind(now)
    .run();
}
