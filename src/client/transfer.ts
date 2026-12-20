import { safeTransferError } from "../shared/errors";
import {
  APPROVAL_DEFAULT_TTL_SECONDS,
  type ApprovalLink,
  type ApprovalRecord,
  CHUNK_BYTES,
  type CreatedTransfer,
  type CreateRequest,
  ENVELOPE_OVERHEAD,
  MAX_BUFFERED_BYTES,
  MAX_PLAIN_BYTES,
  type ManageLink,
  type ManageRecord,
  type OpenedTransfer,
  type PasskeySignatureEvidence,
  type PasskeyVerificationResult,
  PBKDF2_DEFAULT_ITERATIONS,
  type PreparedApprovalTransfer,
  type Progress,
  type ReadLink,
  type TransferInput,
  type TransferOptions,
  TTL_OPTIONS,
  type TtlSeconds,
} from "../shared/protocol";
import {
  computeChunksRootSha256,
  sha256Base64Url,
  verifyPasskeySignatureEvidence,
} from "../shared/webauthn";
import {
  decryptChunk,
  decryptChunkV2,
  decryptManifest,
  decryptManifestV2,
  deriveKeys,
  deriveKeysV2,
  encryptChunk,
  encryptChunkV2,
  encryptManifest,
  encryptManifestV2,
  generatePassphraseSalt,
  generateSecrets,
  generateSecretsV2,
  hashSecret,
} from "./crypto";
import { assertId, assertSecret, decodeBase64Url, encodeBase64Url } from "./encoding";
import {
  abortCheck,
  apiOrigin,
  invalidResponse,
  readBounded,
  readJson,
  record,
  request,
  unixMillis,
} from "./http";
import {
  buildApprovalUrl,
  buildManageUrl,
  buildReadUrl,
  parseApprovalLink as parseApproval,
  parseManageLink as parseManagement,
  parseReadLink as parseRead,
} from "./links";
import { validateManifest } from "./manifest";

export function parseReadLink(url: string): ReadLink {
  return parseRead(url);
}
export function parseManageLink(url: string): ManageLink {
  return parseManagement(url);
}
export function parseApprovalLink(url: string): ApprovalLink {
  return parseApproval(url);
}

const pathFor = (id: string) => `/api/transfers/${id}`;
const maxChunks = Math.ceil(MAX_PLAIN_BYTES / CHUNK_BYTES);

function progress(callback: TransferOptions["onProgress"], value: Progress): void {
  try {
    callback?.(value);
  } catch {
    throw new Error("進捗の表示に失敗しました。転送を中止しました。");
  }
}

function identity(value: unknown, id: string): { id: string; expiresAt: number } {
  const item = record(value, ["id", "expiresAt"]);
  if (item.id !== id || !unixMillis(item.expiresAt)) throw invalidResponse();
  return { id, expiresAt: item.expiresAt };
}

function identityFlexible(
  value: unknown,
  id: string,
): {
  id: string;
  expiresAt: number;
  state?: string;
  approvalExpiresAt?: number;
  manifestSha256?: string;
  chunksRootSha256?: string;
} {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw invalidResponse();
  const item = value as Record<string, unknown>;
  if (item.id !== id || !unixMillis(item.expiresAt)) throw invalidResponse();
  return {
    id,
    expiresAt: item.expiresAt,
    state: typeof item.state === "string" ? item.state : undefined,
    approvalExpiresAt: unixMillis(item.approvalExpiresAt) ? item.approvalExpiresAt : undefined,
    manifestSha256: typeof item.manifestSha256 === "string" ? item.manifestSha256 : undefined,
    chunksRootSha256: typeof item.chunksRootSha256 === "string" ? item.chunksRootSha256 : undefined,
  };
}

function readAuthority(link: ReadLink): ReadLink {
  const copy = { id: link.id, readToken: link.readToken, key: link.key };
  assertId(copy.id);
  assertSecret(copy.readToken);
  assertSecret(copy.key);
  return copy;
}

function manageAuthority(link: ManageLink): ManageLink {
  const copy = { id: link.id, manageToken: link.manageToken };
  assertId(copy.id);
  assertSecret(copy.manageToken);
  return copy;
}

function approvalAuthority(link: ApprovalLink): ApprovalLink {
  const copy: ApprovalLink = {
    id: link.id,
    approvalToken: link.approvalToken,
    key: link.key,
    ...(link.readToken ? { readToken: link.readToken } : {}),
  };
  assertId(copy.id);
  assertSecret(copy.approvalToken);
  assertSecret(copy.key);
  if (copy.readToken) assertSecret(copy.readToken);
  return copy;
}

async function uploadCore(
  input: TransferInput,
  ttlSeconds: TtlSeconds,
  options: TransferOptions & { requireApproval?: boolean } = {},
) {
  const { signal, onProgress } = options;
  abortCheck(signal);
  if (!(input.blob instanceof Blob)) throw new Error("ファイルまたはテキストを選択してください。");
  const blob = input.blob;
  if (input.kind === "text" && blob.size > MAX_BUFFERED_BYTES)
    throw new Error("テキストは100 MB以下にしてください。");
  if (blob.size > MAX_PLAIN_BYTES) throw new Error("ファイルは10 GB以下にしてください。");
  if (!TTL_OPTIONS.includes(ttlSeconds))
    throw new Error("有効期限は1時間・1日・7日から選択してください。");

  const burnAfterRead = options.burnAfterRead === true;
  const passphrase =
    typeof options.passphrase === "string" && options.passphrase.length > 0
      ? options.passphrase
      : undefined;
  const hasPassphrase = passphrase !== undefined;
  const requireApproval = options.requireApproval === true;
  const useV2 = burnAfterRead || hasPassphrase || requireApproval;
  const passphraseIterations = options.passphraseIterations ?? PBKDF2_DEFAULT_ITERATIONS;
  const passphraseSalt = hasPassphrase ? generatePassphraseSalt() : undefined;

  const secrets = useV2 ? generateSecretsV2() : { ...generateSecrets(), approvalToken: "" };
  const chunkCount = Math.max(1, Math.ceil(blob.size / CHUNK_BYTES));
  const manifest = validateManifest(
    useV2
      ? {
          version: 2,
          id: secrets.id,
          kind: input.kind,
          name: input.name,
          mime: input.mime,
          size: blob.size,
          chunkCount,
          chunkBytes: CHUNK_BYTES,
          ttlSeconds,
          burnAfterRead,
          hasPassphrase,
        }
      : {
          version: 1,
          id: secrets.id,
          kind: input.kind,
          name: input.name,
          mime: input.mime,
          size: blob.size,
          chunkCount,
          chunkBytes: CHUNK_BYTES,
          ttlSeconds,
        },
    secrets.id,
  );

  const origin = options.origin ?? apiOrigin();
  const keys = useV2
    ? await deriveKeysV2(
        secrets.key,
        secrets.id,
        hasPassphrase && passphraseSalt
          ? { passphrase, salt: passphraseSalt, iterations: passphraseIterations }
          : undefined,
      )
    : await deriveKeys(secrets.key, secrets.id);

  const encryptedManifestBytes =
    manifest.version === 2
      ? await encryptManifestV2(keys, manifest)
      : await encryptManifest(keys, manifest);
  const encryptedManifest = encodeBase64Url(encryptedManifestBytes);

  const payload: CreateRequest = {
    id: secrets.id,
    encryptedManifest,
    readTokenHash: await hashSecret(secrets.readToken),
    manageTokenHash: await hashSecret(secrets.manageToken),
    cipherBytes: blob.size + ENVELOPE_OVERHEAD * manifest.chunkCount,
    chunkCount: manifest.chunkCount,
    ttlSeconds,
    ...(useV2
      ? {
          version: 2,
          burnAfterRead,
          ...(hasPassphrase && passphraseSalt ? { passphraseSalt, passphraseIterations } : {}),
          requireApproval,
          ...(requireApproval
            ? {
                approvalTokenHash: await hashSecret(secrets.approvalToken),
                approvalTtlSeconds: options.approvalTtlSeconds ?? APPROVAL_DEFAULT_TTL_SECONDS,
              }
            : {}),
        }
      : {}),
  };

  abortCheck(signal);
  let attempted = false;
  try {
    attempted = true;
    const rawCreated = await readJson(
      await request(
        origin,
        "/api/transfers",
        "POST",
        201,
        undefined,
        JSON.stringify(payload),
        "application/json",
        signal,
      ),
      signal,
    );
    const created = useV2
      ? identityFlexible(rawCreated, secrets.id)
      : identity(rawCreated, secrets.id);
    progress(onProgress, { stage: "uploading", done: 0, total: blob.size });
    for (let index = 0; index < manifest.chunkCount; index++) {
      abortCheck(signal);
      const offset = index * CHUNK_BYTES;
      const plaintext = new Uint8Array(
        await blob.slice(offset, offset + CHUNK_BYTES).arrayBuffer(),
      );
      abortCheck(signal);
      progress(onProgress, { stage: "encrypting", done: offset, total: blob.size });
      const encrypted = useV2
        ? await encryptChunkV2(keys, secrets.id, index, plaintext, {
            burnAfterRead,
            hasPassphrase,
          })
        : await encryptChunk(keys, secrets.id, index, plaintext);
      abortCheck(signal);
      progress(onProgress, {
        stage: "encrypting",
        done: offset + plaintext.length,
        total: blob.size,
      });
      const response = await request(
        origin,
        `${pathFor(secrets.id)}/chunks/${index}`,
        "PUT",
        201,
        secrets.manageToken,
        encrypted,
        "application/octet-stream",
        signal,
      );
      await response.body?.cancel().catch(() => undefined);
      progress(onProgress, {
        stage: "uploading",
        done: offset + plaintext.length,
        total: blob.size,
      });
    }
    abortCheck(signal);
    const rawComplete = await readJson(
      await request(
        origin,
        `${pathFor(secrets.id)}/complete`,
        "POST",
        200,
        secrets.manageToken,
        "{}",
        "application/json",
        signal,
      ),
      signal,
    );
    const complete = useV2
      ? identityFlexible(rawComplete, secrets.id)
      : identity(rawComplete, secrets.id);
    if (complete.expiresAt !== created.expiresAt) throw invalidResponse();
    abortCheck(signal);
    const approvalExpiresAt =
      "approvalExpiresAt" in complete && typeof complete.approvalExpiresAt === "number"
        ? complete.approvalExpiresAt
        : complete.expiresAt;
    const manifestSha256 =
      "manifestSha256" in complete && typeof complete.manifestSha256 === "string"
        ? complete.manifestSha256
        : await sha256Base64Url(encryptedManifestBytes);
    const chunksRootSha256 =
      "chunksRootSha256" in complete && typeof complete.chunksRootSha256 === "string"
        ? complete.chunksRootSha256
        : "";
    return {
      origin,
      secrets,
      expiresAt: complete.expiresAt,
      approvalExpiresAt,
      manifestSha256,
      chunksRootSha256,
      burnAfterRead,
      hasPassphrase,
    };
  } catch (error) {
    if (attempted) {
      try {
        await request(
          origin,
          pathFor(secrets.id),
          "DELETE",
          204,
          secrets.manageToken,
          undefined,
          undefined,
          AbortSignal.timeout(5000),
        );
      } catch {
        /* 失効処理はbest effort。 */
      }
    }
    abortCheck(signal);
    throw safeTransferError(error);
  }
}

export async function createTransfer(
  input: TransferInput,
  ttlSeconds: TtlSeconds,
  options: TransferOptions = {},
): Promise<CreatedTransfer> {
  const res = await uploadCore(input, ttlSeconds, { ...options, requireApproval: false });
  return {
    id: res.secrets.id,
    expiresAt: res.expiresAt,
    readUrl: buildReadUrl(res.origin, res.secrets),
    manageUrl: buildManageUrl(res.origin, res.secrets),
    ...(res.burnAfterRead ? { burnAfterRead: true } : {}),
    ...(res.hasPassphrase ? { hasPassphrase: true } : {}),
  };
}

export async function prepareApprovalTransfer(
  input: TransferInput,
  ttlSeconds: TtlSeconds,
  options: TransferOptions = {},
): Promise<PreparedApprovalTransfer> {
  const res = await uploadCore(input, ttlSeconds, { ...options, requireApproval: true });
  return {
    id: res.secrets.id,
    state: "pending_approval",
    approvalUrl: buildApprovalUrl(res.origin, {
      id: res.secrets.id,
      approvalToken: res.secrets.approvalToken,
      key: res.secrets.key,
      readToken: res.secrets.readToken,
    }),
    readUrl: buildReadUrl(res.origin, res.secrets),
    manageUrl: buildManageUrl(res.origin, res.secrets),
    expiresAt: res.expiresAt,
    approvalExpiresAt: res.approvalExpiresAt,
    manifestSha256: res.manifestSha256,
    chunksRootSha256: res.chunksRootSha256,
    burnAfterRead: res.burnAfterRead,
    hasPassphrase: res.hasPassphrase,
  };
}

export interface InspectedTransfer {
  id: string;
  version: 1 | 2;
  expiresAt: number;
  burnAfterRead: boolean;
  hasPassphrase: boolean;
  signatureVerification: PasskeyVerificationResult;
  decrypt: (passphrase?: string, signal?: AbortSignal) => Promise<OpenedTransfer>;
}

export async function inspectTransfer(
  link: ReadLink,
  options: TransferOptions = {},
): Promise<InspectedTransfer> {
  const authority = readAuthority(link);
  const origin = options.origin ?? apiOrigin();
  abortCheck(options.signal);
  const raw = await readJson(
    await request(
      origin,
      pathFor(authority.id),
      "GET",
      200,
      authority.readToken,
      undefined,
      undefined,
      options.signal,
    ),
    options.signal,
  );
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw invalidResponse();
  const obj = raw as Record<string, unknown>;
  const isV2 = obj.version === 2;
  const item = isV2
    ? obj
    : record(raw, ["id", "encryptedManifest", "cipherBytes", "chunkCount", "expiresAt"]);

  if (
    item.id !== authority.id ||
    typeof item.encryptedManifest !== "string" ||
    !unixMillis(item.expiresAt) ||
    !Number.isSafeInteger(item.chunkCount) ||
    (item.chunkCount as number) < 1 ||
    (item.chunkCount as number) > maxChunks ||
    !Number.isSafeInteger(item.cipherBytes) ||
    (item.cipherBytes as number) < ENVELOPE_OVERHEAD ||
    (item.cipherBytes as number) > MAX_PLAIN_BYTES + ENVELOPE_OVERHEAD * maxChunks
  )
    throw invalidResponse();

  const envelope = decodeBase64Url(item.encryptedManifest);
  const actualManifestSha256 = await sha256Base64Url(envelope);
  const burnAfterRead = isV2 && item.burnAfterRead === true;
  const passphraseSalt =
    isV2 && typeof item.passphraseSalt === "string" ? item.passphraseSalt : null;
  const passphraseIterations =
    isV2 && typeof item.passphraseIterations === "number"
      ? item.passphraseIterations
      : PBKDF2_DEFAULT_ITERATIONS;
  const hasPassphrase = passphraseSalt !== null;
  const chunksRootSha256 =
    isV2 && typeof item.chunksRootSha256 === "string" ? item.chunksRootSha256 : "";
  const ttlSeconds =
    isV2 && TTL_OPTIONS.includes(item.ttlSeconds as TtlSeconds)
      ? (item.ttlSeconds as TtlSeconds)
      : (86_400 as TtlSeconds);

  if (
    isV2 &&
    typeof item.manifestSha256 === "string" &&
    item.manifestSha256 !== actualManifestSha256
  ) {
    throw invalidResponse();
  }

  const signatureVerification: PasskeyVerificationResult = isV2
    ? await verifyPasskeySignatureEvidence({
        evidence: (item.signature as PasskeySignatureEvidence | null | undefined) ?? null,
        id: authority.id,
        manifestSha256: actualManifestSha256,
        chunksRootSha256,
        chunkCount: item.chunkCount as number,
        cipherBytes: item.cipherBytes as number,
        ttlSeconds,
        burnAfterRead,
        hasPassphrase,
        expiresAt: item.expiresAt,
        expectedOrigin: origin,
      })
    : { signed: false, verified: false };

  const decrypt = async (passphrase?: string, signal?: AbortSignal): Promise<OpenedTransfer> => {
    abortCheck(signal ?? options.signal);
    const keys = isV2
      ? await deriveKeysV2(
          authority.key,
          authority.id,
          hasPassphrase
            ? {
                passphrase: passphrase ?? "",
                salt: passphraseSalt,
                iterations: passphraseIterations,
              }
            : undefined,
        )
      : await deriveKeys(authority.key, authority.id);
    const manifest = isV2
      ? await decryptManifestV2(keys, authority.id, envelope, { burnAfterRead, hasPassphrase })
      : await decryptManifest(keys, authority.id, envelope);
    if (
      item.chunkCount !== manifest.chunkCount ||
      item.cipherBytes !== manifest.size + ENVELOPE_OVERHEAD * manifest.chunkCount
    )
      throw invalidResponse();
    abortCheck(signal ?? options.signal);

    async function receive(
      write: (plaintext: Uint8Array<ArrayBuffer>) => Promise<void>,
      receiveOptions: TransferOptions,
    ): Promise<void> {
      const { signal: recvSignal, onProgress } = receiveOptions;
      let size = 0;
      abortCheck(recvSignal);
      let claimToken: string | undefined;
      if (burnAfterRead) {
        const claimRaw = await readJson(
          await request(
            origin,
            `${pathFor(authority.id)}/claim`,
            "POST",
            200,
            authority.readToken,
            "{}",
            "application/json",
            recvSignal,
          ),
          recvSignal,
        );
        if (
          !claimRaw ||
          typeof claimRaw !== "object" ||
          typeof (claimRaw as Record<string, unknown>).claimToken !== "string"
        ) {
          throw invalidResponse();
        }
        claimToken = (claimRaw as { claimToken: string }).claimToken;
      }

      progress(onProgress, { stage: "downloading", done: 0, total: manifest.size });
      const chunkHashes: string[] = [];
      for (let index = 0; index < manifest.chunkCount; index++) {
        abortCheck(recvSignal);
        const plainBytes = Math.min(CHUNK_BYTES, manifest.size - index * CHUNK_BYTES);
        const expectedBytes = plainBytes + ENVELOPE_OVERHEAD;
        const response = await request(
          origin,
          `${pathFor(authority.id)}/chunks/${index}`,
          "GET",
          200,
          authority.readToken,
          undefined,
          undefined,
          recvSignal,
          claimToken ? { "X-Send-Claim": claimToken } : undefined,
        );
        const encrypted = await readBounded(
          response,
          expectedBytes,
          "application/octet-stream",
          recvSignal,
        );
        if (encrypted.length !== expectedBytes) throw invalidResponse();
        if (isV2 && chunksRootSha256) {
          chunkHashes.push(await sha256Base64Url(encrypted));
        }
        const plaintext = isV2
          ? await decryptChunkV2(keys, authority.id, index, encrypted, {
              burnAfterRead,
              hasPassphrase,
            })
          : await decryptChunk(keys, authority.id, index, encrypted);
        abortCheck(recvSignal);
        if (plaintext.length !== plainBytes) throw invalidResponse();
        await write(plaintext);
        abortCheck(recvSignal);
        size += plainBytes;
        progress(onProgress, { stage: "downloading", done: size, total: manifest.size });
      }
      abortCheck(recvSignal);
      if (size !== manifest.size) throw invalidResponse();
      if (isV2 && chunksRootSha256) {
        const computed = await computeChunksRootSha256(chunkHashes);
        if (computed !== chunksRootSha256) throw invalidResponse();
      }
    }

    return {
      manifest: { ...manifest },
      expiresAt: item.expiresAt as number,
      burnAfterRead,
      hasPassphrase,
      signatureVerification,
      download: async (downloadOptions: TransferOptions = {}) => {
        const receiveOptions = { ...options, ...downloadOptions };
        abortCheck(receiveOptions.signal);
        if (manifest.size > MAX_BUFFERED_BYTES)
          throw new Error("100 MBを超えるファイルはストリーミング保存を使用してください。");
        const parts: Uint8Array<ArrayBuffer>[] = [];
        await receive(async (plaintext) => {
          parts.push(plaintext);
        }, receiveOptions);
        abortCheck(receiveOptions.signal);
        return new Blob(parts, { type: manifest.mime });
      },
      downloadTo: async (sink, downloadOptions: TransferOptions = {}) => {
        const receiveOptions = { ...options, ...downloadOptions };
        let writer: WritableStreamDefaultWriter<Uint8Array<ArrayBuffer>> | undefined;
        try {
          writer = sink.getWriter();
          const target = writer;
          await receive((plaintext) => target.write(plaintext), receiveOptions);
          abortCheck(receiveOptions.signal);
          await target.close();
          abortCheck(receiveOptions.signal);
        } catch (error) {
          const failure = receiveOptions.signal?.aborted
            ? new Error("転送を中止しました。")
            : safeTransferError(error);
          await writer?.abort(failure).catch(() => undefined);
          throw failure;
        } finally {
          writer?.releaseLock();
        }
      },
    };
  };

  return {
    id: authority.id,
    version: isV2 ? 2 : 1,
    expiresAt: item.expiresAt as number,
    burnAfterRead,
    hasPassphrase,
    signatureVerification,
    decrypt,
  };
}

export async function openTransfer(
  link: ReadLink,
  options: TransferOptions & { inspected?: InspectedTransfer } = {},
): Promise<OpenedTransfer> {
  const inspected = options.inspected ?? (await inspectTransfer(link, options));
  return inspected.decrypt(options.passphrase, options.signal);
}

export async function getManagement(link: ManageLink): Promise<ManageRecord> {
  const authority = manageAuthority(link);
  const raw = await readJson(
    await request(
      apiOrigin(),
      `${pathFor(authority.id)}/manage`,
      "GET",
      200,
      authority.manageToken,
    ),
  );
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw invalidResponse();
  const obj = raw as Record<string, unknown>;
  const hasV2 = "burnAfterRead" in obj || "approvalExpiresAt" in obj || "signatureSummary" in obj;
  const item = hasV2
    ? obj
    : record(raw, ["id", "state", "chunkCount", "uploadedChunks", "expiresAt"]);
  if (
    item.id !== authority.id ||
    !["uploading", "pending_approval", "ready", "revoked"].includes(item.state as string) ||
    !unixMillis(item.expiresAt) ||
    !Number.isSafeInteger(item.chunkCount) ||
    (item.chunkCount as number) < 1 ||
    (item.chunkCount as number) > maxChunks ||
    !Number.isSafeInteger(item.uploadedChunks) ||
    (item.uploadedChunks as number) < 0 ||
    (item.uploadedChunks as number) > (item.chunkCount as number) ||
    (item.state === "ready" && item.uploadedChunks !== item.chunkCount)
  )
    throw invalidResponse();
  return {
    id: authority.id,
    state: item.state as ManageRecord["state"],
    chunkCount: item.chunkCount as number,
    uploadedChunks: item.uploadedChunks as number,
    expiresAt: item.expiresAt,
    ...(hasV2
      ? {
          burnAfterRead: item.burnAfterRead === true,
          hasPassphrase: item.hasPassphrase === true,
          approvalExpiresAt: unixMillis(item.approvalExpiresAt) ? item.approvalExpiresAt : null,
          approvedAt: unixMillis(item.approvedAt) ? item.approvedAt : null,
          signatureSummary:
            (item.signatureSummary as ManageRecord["signatureSummary"] | undefined) ?? null,
        }
      : {}),
  };
}

export async function revokeTransfer(link: ManageLink): Promise<void> {
  const authority = manageAuthority(link);
  await request(apiOrigin(), pathFor(authority.id), "DELETE", 204, authority.manageToken);
}

export async function getApproval(
  link: ApprovalLink,
  signal?: AbortSignal,
): Promise<ApprovalRecord> {
  const authority = approvalAuthority(link);
  const origin = apiOrigin();
  const raw = await readJson(
    await request(
      origin,
      `${pathFor(authority.id)}/approval`,
      "GET",
      200,
      authority.approvalToken,
      undefined,
      undefined,
      signal,
    ),
    signal,
  );
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw invalidResponse();
  const obj = raw as ApprovalRecord;
  if (obj.id !== authority.id || obj.state !== "pending_approval") throw invalidResponse();
  const actualSha = await sha256Base64Url(decodeBase64Url(obj.encryptedManifest));
  if (actualSha !== obj.manifestSha256) throw invalidResponse();
  return obj;
}

export async function decryptApprovalManifest(
  link: ApprovalLink,
  approval: ApprovalRecord,
  passphrase?: string,
) {
  const authority = approvalAuthority(link);
  const hasPassphrase = approval.passphraseSalt !== null;
  const keys = await deriveKeysV2(
    authority.key,
    authority.id,
    hasPassphrase && approval.passphraseSalt
      ? {
          passphrase: passphrase ?? "",
          salt: approval.passphraseSalt,
          iterations: approval.passphraseIterations ?? PBKDF2_DEFAULT_ITERATIONS,
        }
      : undefined,
  );
  return decryptManifestV2(keys, authority.id, decodeBase64Url(approval.encryptedManifest), {
    burnAfterRead: approval.burnAfterRead,
    hasPassphrase,
  });
}

export async function previewApprovalText(
  link: ApprovalLink,
  approval: ApprovalRecord,
  passphrase?: string,
  signal?: AbortSignal,
): Promise<string> {
  const authority = approvalAuthority(link);
  const manifest = await decryptApprovalManifest(link, approval, passphrase);
  if (manifest.kind !== "text" || manifest.size > 1_048_576 || manifest.chunkCount !== 1) {
    throw new Error("1 MB以下の文章のみプレビューできます。");
  }
  const hasPassphrase = approval.passphraseSalt !== null;
  const keys = await deriveKeysV2(
    authority.key,
    authority.id,
    hasPassphrase && approval.passphraseSalt
      ? {
          passphrase: passphrase ?? "",
          salt: approval.passphraseSalt,
          iterations: approval.passphraseIterations ?? PBKDF2_DEFAULT_ITERATIONS,
        }
      : undefined,
  );
  const response = await request(
    apiOrigin(),
    `${pathFor(authority.id)}/approval/chunks/0`,
    "GET",
    200,
    authority.approvalToken,
    undefined,
    undefined,
    signal,
  );
  const expectedBytes = manifest.size + ENVELOPE_OVERHEAD;
  const encrypted = await readBounded(response, expectedBytes, "application/octet-stream", signal);
  const plain = await decryptChunkV2(keys, authority.id, 0, encrypted, {
    burnAfterRead: approval.burnAfterRead,
    hasPassphrase,
  });
  return new TextDecoder("utf-8", { fatal: true }).decode(plain);
}

export async function rejectApproval(link: ApprovalLink): Promise<void> {
  const authority = approvalAuthority(link);
  await request(
    apiOrigin(),
    `${pathFor(authority.id)}/approval/reject`,
    "POST",
    200,
    authority.approvalToken,
    "{}",
    "application/json",
  );
}
