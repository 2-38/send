export const VERSION = 1;
export const VERSION_V2 = 2;
export const MAX_PLAIN_BYTES = 10_000_000_000;
export const MAX_BUFFERED_BYTES = 100_000_000;
export const CHUNK_BYTES = 4_194_304;
export const ENVELOPE_OVERHEAD = 28;
export const MAX_MANIFEST_BYTES = 8_192;
export const TTL_OPTIONS = [3_600, 86_400, 604_800] as const;
export type TtlSeconds = (typeof TTL_OPTIONS)[number];

export const PBKDF2_DEFAULT_ITERATIONS = 600_000;
export const PBKDF2_MIN_ITERATIONS = 100_000;
export const PBKDF2_MAX_ITERATIONS = 2_000_000;
export const APPROVAL_DEFAULT_TTL_SECONDS = 1_200; // 20 minutes
export const APPROVAL_MIN_TTL_SECONDS = 300; // 5 minutes
export const APPROVAL_MAX_TTL_SECONDS = 1_800; // 30 minutes

export interface ManifestV1 {
  version: 1;
  id: string;
  kind: "file" | "text";
  name: string;
  mime: string;
  size: number;
  chunkCount: number;
  chunkBytes: number;
  ttlSeconds: TtlSeconds;
}

export interface ManifestV2 {
  version: 2;
  id: string;
  kind: "file" | "text";
  name: string;
  mime: string;
  size: number;
  chunkCount: number;
  chunkBytes: number;
  ttlSeconds: TtlSeconds;
  burnAfterRead: boolean;
  hasPassphrase: boolean;
}

export type Manifest = ManifestV1 | ManifestV2;

export interface PasskeySignatureEvidence {
  version: 2;
  credentialId: string;
  publicKeySpki: string;
  keyFingerprint: string;
  label: string;
  signedAt: number;
  approvalNonce: string;
  manifestSha256: string;
  chunksRootSha256: string;
  authenticatorData: string;
  clientDataJSON: string;
  signature: string;
}

export interface PasskeyVerificationResult {
  signed: boolean;
  verified: boolean;
  keyFingerprint?: string;
  label?: string;
  signedAt?: number;
  reason?: string;
}

export interface ApprovalSigningPayload {
  v: 2;
  action: "send-approve";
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
}

export interface CreateRequest {
  id: string;
  readTokenHash: string;
  manageTokenHash: string;
  encryptedManifest: string;
  cipherBytes: number;
  chunkCount: number;
  ttlSeconds: TtlSeconds;
  // v2 optional extensions (omitted for v1)
  version?: 1 | 2;
  burnAfterRead?: boolean;
  passphraseSalt?: string;
  passphraseIterations?: number;
  requireApproval?: boolean;
  approvalTokenHash?: string;
  approvalTtlSeconds?: number;
}

export interface TransferRecord {
  id: string;
  encryptedManifest: string;
  cipherBytes: number;
  chunkCount: number;
  expiresAt: number;
  // v2 fields (present on v2 transfers)
  version?: 2;
  ttlSeconds?: TtlSeconds;
  burnAfterRead?: boolean;
  passphraseSalt?: string | null;
  passphraseIterations?: number | null;
  manifestSha256?: string;
  chunksRootSha256?: string;
  signature?: PasskeySignatureEvidence | null;
}

export type TransferState = "uploading" | "pending_approval" | "ready" | "revoked";

export interface ManageRecord {
  id: string;
  state: TransferState;
  chunkCount: number;
  uploadedChunks: number;
  expiresAt: number;
  // v2 optional fields
  burnAfterRead?: boolean;
  hasPassphrase?: boolean;
  approvalExpiresAt?: number | null;
  approvedAt?: number | null;
  signatureSummary?: {
    keyFingerprint: string;
    label: string;
    signedAt: number;
  } | null;
}

export interface ApprovalRecord {
  id: string;
  state: "pending_approval";
  encryptedManifest: string;
  manifestSha256: string;
  chunksRootSha256: string;
  cipherBytes: number;
  chunkCount: number;
  ttlSeconds: TtlSeconds;
  burnAfterRead: boolean;
  passphraseSalt: string | null;
  passphraseIterations: number | null;
  expiresAt: number;
  approvalExpiresAt: number;
}

export interface ReadLink {
  id: string;
  readToken: string;
  key: string;
}

export interface ManageLink {
  id: string;
  manageToken: string;
}

export interface ApprovalLink {
  id: string;
  approvalToken: string;
  key: string;
  readToken?: string;
}

export interface TransferInput {
  blob: Blob;
  kind: "file" | "text";
  name: string;
  mime: string;
}

export interface Progress {
  stage: "encrypting" | "uploading" | "downloading";
  done: number;
  total: number;
}

export interface TransferOptions {
  signal?: AbortSignal;
  onProgress?: (progress: Progress) => void;
  burnAfterRead?: boolean;
  passphrase?: string;
  passphraseIterations?: number;
  requireApproval?: boolean;
  approvalTtlSeconds?: number;
  origin?: string;
}

export interface CreatedTransfer {
  id: string;
  readUrl: string;
  manageUrl: string;
  expiresAt: number;
  burnAfterRead?: boolean;
  hasPassphrase?: boolean;
  signature?: PasskeySignatureEvidence | null;
}

export interface PreparedApprovalTransfer {
  id: string;
  state: "pending_approval";
  approvalUrl: string;
  readUrl: string;
  manageUrl: string;
  expiresAt: number;
  approvalExpiresAt: number;
  manifestSha256: string;
  chunksRootSha256: string;
  burnAfterRead: boolean;
  hasPassphrase: boolean;
}

export interface OpenedTransfer {
  manifest: Manifest;
  expiresAt: number;
  burnAfterRead?: boolean;
  hasPassphrase?: boolean;
  signatureVerification?: PasskeyVerificationResult;
  download: (options?: TransferOptions) => Promise<Blob>;
  downloadTo: (
    sink: WritableStream<Uint8Array<ArrayBuffer>>,
    options?: TransferOptions,
  ) => Promise<void>;
}
