import { TransferError } from "../shared/errors";
import {
  CHUNK_BYTES,
  ENVELOPE_OVERHEAD,
  MAX_MANIFEST_BYTES,
  MAX_PLAIN_BYTES,
  type Manifest,
  type ManifestV2,
  PBKDF2_DEFAULT_ITERATIONS,
  PBKDF2_MAX_ITERATIONS,
  PBKDF2_MIN_ITERATIONS,
} from "../shared/protocol";
import { assertId, decodeBase64Url, encodeBase64Url } from "./encoding";
import { validateManifest } from "./manifest";

export { decodeBase64Url, encodeBase64Url } from "./encoding";
export {
  buildApprovalUrl,
  buildManageUrl,
  buildReadUrl,
  parseApprovalLink,
  parseManageLink,
  parseReadLink,
  redactSecrets,
} from "./links";
export { validateManifest } from "./manifest";

export interface TransferSecrets {
  id: string;
  key: string;
  readToken: string;
  manageToken: string;
}

export interface TransferSecretsV2 extends TransferSecrets {
  approvalToken: string;
}

export interface TransferKeys {
  manifest: CryptoKey;
  chunk: CryptoKey;
}

export interface PassphraseDeriveOptions {
  passphrase: string;
  salt: string;
  iterations?: number;
}

export interface V2AadContext {
  burnAfterRead: boolean;
  hasPassphrase: boolean;
}

const utf8 = new TextEncoder();

export function generateSecrets(): TransferSecrets {
  const random = (size: number) => encodeBase64Url(crypto.getRandomValues(new Uint8Array(size)));
  return { id: random(16), key: random(32), readToken: random(32), manageToken: random(32) };
}

export function generateSecretsV2(): TransferSecretsV2 {
  const random = (size: number) => encodeBase64Url(crypto.getRandomValues(new Uint8Array(size)));
  return {
    id: random(16),
    key: random(32),
    readToken: random(32),
    manageToken: random(32),
    approvalToken: random(32),
  };
}

export function generatePassphraseSalt(): string {
  return encodeBase64Url(crypto.getRandomValues(new Uint8Array(16)));
}

export async function hashSecret(secret: string): Promise<string> {
  return encodeBase64Url(
    new Uint8Array(await crypto.subtle.digest("SHA-256", decodeBase64Url(secret, 32))),
  );
}

export async function deriveKeys(key: string, id: string): Promise<TransferKeys> {
  assertId(id);
  const root = await crypto.subtle.importKey("raw", decodeBase64Url(key, 32), "HKDF", false, [
    "deriveKey",
  ]);
  const derive = (context: string) =>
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

export async function deriveKeysV2(
  key: string,
  id: string,
  passphraseOptions?: PassphraseDeriveOptions,
): Promise<TransferKeys> {
  assertId(id);
  const rootBytes = decodeBase64Url(key, 32);
  let ikm: Uint8Array<ArrayBuffer>;
  let suffix = "";
  if (passphraseOptions) {
    const { passphrase, salt } = passphraseOptions;
    const iterations = passphraseOptions.iterations ?? PBKDF2_DEFAULT_ITERATIONS;
    if (
      typeof passphrase !== "string" ||
      passphrase.length === 0 ||
      passphrase.length > 1024 ||
      !Number.isSafeInteger(iterations) ||
      iterations < PBKDF2_MIN_ITERATIONS ||
      iterations > PBKDF2_MAX_ITERATIONS
    ) {
      throw invalid();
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
        {
          name: "PBKDF2",
          hash: "SHA-256",
          salt: pbkdf2Salt,
          iterations,
        },
        baseKey,
        256,
      ),
    );
    ikm = new Uint8Array(rootBytes.length + passBits.length);
    ikm.set(rootBytes, 0);
    ikm.set(passBits, rootBytes.length);
    suffix = "+passphrase";
  } else {
    ikm = rootBytes;
  }

  const hkdfKey = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveKey"]);
  const derive = (context: string) =>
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

async function encrypt(
  key: CryptoKey,
  aad: string,
  plaintext: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: nonce, additionalData: utf8.encode(aad), tagLength: 128 },
      key,
      new Uint8Array(plaintext),
    ),
  );
  const envelope = new Uint8Array(nonce.length + ciphertext.length);
  envelope.set(nonce);
  envelope.set(ciphertext, nonce.length);
  return envelope;
}

async function decrypt(
  key: CryptoKey,
  aad: string,
  envelope: Uint8Array,
  maximum: number,
): Promise<Uint8Array<ArrayBuffer>> {
  if (envelope.length < ENVELOPE_OVERHEAD || envelope.length > maximum) throw invalid();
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
    throw invalid();
  }
}

export async function encryptManifest(
  keys: TransferKeys,
  manifest: Manifest,
): Promise<Uint8Array<ArrayBuffer>> {
  const value = validateManifest(manifest, manifest.id);
  if (value.version === 2) {
    return encryptManifestV2(keys, value);
  }
  const plaintext = utf8.encode(JSON.stringify(value));
  if (plaintext.length + ENVELOPE_OVERHEAD > MAX_MANIFEST_BYTES) throw invalid();
  return encrypt(keys.manifest, `send/v1/${value.id}/manifest`, plaintext);
}

export async function decryptManifest(
  keys: TransferKeys,
  id: string,
  envelope: Uint8Array,
): Promise<Manifest> {
  assertId(id);
  const plaintext = await decrypt(
    keys.manifest,
    `send/v1/${id}/manifest`,
    envelope,
    MAX_MANIFEST_BYTES,
  );
  try {
    const parsed = validateManifest(
      JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(plaintext)),
      id,
    );
    if (parsed.version !== 1) throw invalid();
    return parsed;
  } catch {
    throw invalid();
  }
}

function manifestAadV2(id: string, ctx: V2AadContext): string {
  assertId(id);
  return `send/v2/${id}/manifest/${ctx.burnAfterRead ? 1 : 0}/${ctx.hasPassphrase ? 1 : 0}`;
}

function chunkAadV2(id: string, index: number, ctx: V2AadContext): string {
  assertId(id);
  if (
    !Number.isSafeInteger(index) ||
    index < 0 ||
    index >= Math.ceil(MAX_PLAIN_BYTES / CHUNK_BYTES)
  )
    throw invalid();
  return `send/v2/${id}/chunk/${index}/${ctx.burnAfterRead ? 1 : 0}/${ctx.hasPassphrase ? 1 : 0}`;
}

export async function encryptManifestV2(
  keys: TransferKeys,
  manifest: ManifestV2,
): Promise<Uint8Array<ArrayBuffer>> {
  const value = validateManifest(manifest, manifest.id);
  if (value.version !== 2) throw invalid();
  const plaintext = utf8.encode(JSON.stringify(value));
  if (plaintext.length + ENVELOPE_OVERHEAD > MAX_MANIFEST_BYTES) throw invalid();
  return encrypt(
    keys.manifest,
    manifestAadV2(value.id, {
      burnAfterRead: value.burnAfterRead,
      hasPassphrase: value.hasPassphrase,
    }),
    plaintext,
  );
}

export async function decryptManifestV2(
  keys: TransferKeys,
  id: string,
  envelope: Uint8Array,
  ctx: V2AadContext,
): Promise<ManifestV2> {
  assertId(id);
  const plaintext = await decrypt(
    keys.manifest,
    manifestAadV2(id, ctx),
    envelope,
    MAX_MANIFEST_BYTES,
  );
  try {
    const parsed = validateManifest(
      JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(plaintext)),
      id,
    );
    if (
      parsed.version !== 2 ||
      parsed.burnAfterRead !== ctx.burnAfterRead ||
      parsed.hasPassphrase !== ctx.hasPassphrase
    ) {
      throw invalid();
    }
    return parsed;
  } catch {
    throw invalid();
  }
}

function chunkAad(id: string, index: number): string {
  assertId(id);
  if (
    !Number.isSafeInteger(index) ||
    index < 0 ||
    index >= Math.ceil(MAX_PLAIN_BYTES / CHUNK_BYTES)
  )
    throw invalid();
  return `send/v1/${id}/chunk/${index}`;
}

export async function encryptChunk(
  keys: TransferKeys,
  id: string,
  index: number,
  plaintext: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  const aad = chunkAad(id, index);
  if (plaintext.length > CHUNK_BYTES) throw invalid();
  return encrypt(keys.chunk, aad, plaintext);
}

export async function decryptChunk(
  keys: TransferKeys,
  id: string,
  index: number,
  envelope: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  return decrypt(keys.chunk, chunkAad(id, index), envelope, CHUNK_BYTES + ENVELOPE_OVERHEAD);
}

export async function encryptChunkV2(
  keys: TransferKeys,
  id: string,
  index: number,
  plaintext: Uint8Array,
  ctx: V2AadContext,
): Promise<Uint8Array<ArrayBuffer>> {
  const aad = chunkAadV2(id, index, ctx);
  if (plaintext.length > CHUNK_BYTES) throw invalid();
  return encrypt(keys.chunk, aad, plaintext);
}

export async function decryptChunkV2(
  keys: TransferKeys,
  id: string,
  index: number,
  envelope: Uint8Array,
  ctx: V2AadContext,
): Promise<Uint8Array<ArrayBuffer>> {
  return decrypt(keys.chunk, chunkAadV2(id, index, ctx), envelope, CHUNK_BYTES + ENVELOPE_OVERHEAD);
}

function invalid(): TransferError {
  return new TransferError("decryption");
}
