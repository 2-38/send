import { describe, expect, it } from "vitest";
import {
  buildApprovalUrl,
  decryptChunkV2,
  decryptManifestV2,
  deriveKeys,
  deriveKeysV2,
  encodeBase64Url,
  encryptChunkV2,
  encryptManifestV2,
  generatePassphraseSalt,
  generateSecretsV2,
  parseApprovalLink,
  redactSecrets,
  validateManifest,
} from "../src/client/crypto";
import { CHUNK_BYTES, type ManifestV2, PBKDF2_DEFAULT_ITERATIONS } from "../src/shared/protocol";
import {
  buildApprovalSigningPayload,
  computeApprovalChallenge,
  computeKeyFingerprint,
  derToRawP256,
  rawToDerP256,
  verifyWebAuthnAssertion,
  verifyWebAuthnRegistration,
} from "../src/shared/webauthn";

const id = "AAECAwQFBgcICQoLDA0ODw";
const key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
const salt = "AQIDBAUGBwgJCgsMDQ4PEA";

function manifestV2(changes: Record<string, unknown> = {}): ManifestV2 {
  return {
    version: 2,
    id,
    kind: "text",
    name: "secret.txt",
    mime: "text/plain;charset=utf-8",
    size: 12,
    chunkCount: 1,
    chunkBytes: CHUNK_BYTES,
    ttlSeconds: 3600,
    burnAfterRead: true,
    hasPassphrase: true,
    ...changes,
  } as ManifestV2;
}

// Helper: minimal CBOR encoder for synthetic WebAuthn tests (real ECDSA P-256 keys).
function cborUint(major: number, n: number): Uint8Array {
  const prefix = major << 5;
  if (n < 24) return new Uint8Array([prefix | n]);
  if (n < 256) return new Uint8Array([prefix | 24, n]);
  return new Uint8Array([prefix | 25, (n >> 8) & 0xff, n & 0xff]);
}
function cborNegInt(n: number): Uint8Array {
  return cborUint(1, -1 - n);
}
function cborBytes(b: Uint8Array): Uint8Array {
  const hdr = cborUint(2, b.length);
  const out = new Uint8Array(hdr.length + b.length);
  out.set(hdr);
  out.set(b, hdr.length);
  return out;
}
function cborText(s: string): Uint8Array {
  const b = new TextEncoder().encode(s);
  const hdr = cborUint(3, b.length);
  const out = new Uint8Array(hdr.length + b.length);
  out.set(hdr);
  out.set(b, hdr.length);
  return out;
}
function concatBytes(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const total = parts.reduce((sum, p) => sum + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}
function cborMap(entries: [Uint8Array, Uint8Array][]): Uint8Array {
  return concatBytes(cborUint(5, entries.length), ...entries.flat());
}

async function createSyntheticPasskey(rpId: string, origin: string, challenge: string) {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
    "sign",
    "verify",
  ]);
  const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const spkiPub = new Uint8Array(await crypto.subtle.exportKey("spki", pair.publicKey));
  const x = rawPub.slice(1, 33);
  const y = rawPub.slice(33, 65);
  const coseKey = cborMap([
    [cborUint(0, 1), cborUint(0, 2)], // kty: EC2
    [cborUint(0, 3), cborNegInt(-7)], // alg: ES256
    [cborNegInt(-1), cborUint(0, 1)], // crv: P-256
    [cborNegInt(-2), cborBytes(x)], // x
    [cborNegInt(-3), cborBytes(y)], // y
  ]);
  const credId = crypto.getRandomValues(new Uint8Array(32));
  const rpIdHash = new Uint8Array(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(rpId)),
  );
  const flags = new Uint8Array([0x01 | 0x04 | 0x40]); // UP | UV | AT
  const signCount = new Uint8Array([0, 0, 0, 0]);
  const aaguid = new Uint8Array(16);
  const credLen = new Uint8Array([(credId.length >> 8) & 0xff, credId.length & 0xff]);
  const authData = concatBytes(rpIdHash, flags, signCount, aaguid, credLen, credId, coseKey);
  const attestationObject = cborMap([
    [cborText("fmt"), cborText("none")],
    [cborText("attStmt"), cborMap([])],
    [cborText("authData"), cborBytes(authData)],
  ]);
  const clientDataJSON = new TextEncoder().encode(
    JSON.stringify({
      type: "webauthn.create",
      challenge,
      origin,
      crossOrigin: false,
    }),
  );
  return {
    pair,
    credId,
    credIdB64: encodeBase64Url(credId),
    spkiB64: encodeBase64Url(spkiPub),
    attestationObjectB64: encodeBase64Url(attestationObject),
    clientDataJSONB64: encodeBase64Url(clientDataJSON),
  };
}

async function signSyntheticAssertion(
  privateKey: CryptoKey,
  rpId: string,
  origin: string,
  challenge: string,
  opts: { flags?: number; signCount?: number; crossOrigin?: boolean } = {},
) {
  const rpIdHash = new Uint8Array(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(rpId)),
  );
  const flags = new Uint8Array([opts.flags ?? 0x01 | 0x04]); // UP | UV
  const count = opts.signCount ?? 1;
  const signCount = new Uint8Array([
    (count >>> 24) & 0xff,
    (count >>> 16) & 0xff,
    (count >>> 8) & 0xff,
    count & 0xff,
  ]);
  const authenticatorData = concatBytes(rpIdHash, flags, signCount);
  const clientDataJSON = new TextEncoder().encode(
    JSON.stringify({
      type: "webauthn.get",
      challenge,
      origin,
      crossOrigin: opts.crossOrigin ?? false,
    }),
  );
  const clientDataHash = new Uint8Array(await crypto.subtle.digest("SHA-256", clientDataJSON));
  const signedData = concatBytes(authenticatorData, clientDataHash);
  const rawSig = new Uint8Array(
    await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, signedData),
  );
  const derSig = rawToDerP256(rawSig);
  return {
    authenticatorData: encodeBase64Url(authenticatorData),
    clientDataJSON: encodeBase64Url(clientDataJSON),
    signature: encodeBase64Url(derSig),
  };
}

describe("send v2 crypto & passphrase", () => {
  it("generates independent v2 secrets including distinct approvalToken and 16-byte salt", () => {
    const s = generateSecretsV2();
    expect(new Set([s.key, s.readToken, s.manageToken, s.approvalToken]).size).toBe(4);
    expect(s.approvalToken).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const generatedSalt = generatePassphraseSalt();
    expect(generatedSalt).toMatch(/^[A-Za-z0-9_-]{22}$/);
  });

  it("derives distinct v2 keys from v1 and combines passphrase via PBKDF2+HKDF", async () => {
    const v1 = await deriveKeys(key, id);
    const v2NoPass = await deriveKeysV2(key, id);
    const v2Pass = await deriveKeysV2(key, id, {
      passphrase: "correct horse battery staple",
      salt,
      iterations: 100_000,
    });
    const v2WrongPass = await deriveKeysV2(key, id, {
      passphrase: "wrong passphrase",
      salt,
      iterations: 100_000,
    });
    const v2WrongKey = await deriveKeysV2(generateSecretsV2().key, id, {
      passphrase: "correct horse battery staple",
      salt,
      iterations: 100_000,
    });

    const m = manifestV2({ burnAfterRead: true, hasPassphrase: true });
    const enc = await encryptManifestV2(v2Pass, m);
    expect(
      await decryptManifestV2(v2Pass, id, enc, { burnAfterRead: true, hasPassphrase: true }),
    ).toEqual(m);

    // Link key alone (no passphrase) cannot decrypt
    await expect(
      decryptManifestV2(v2NoPass, id, enc, { burnAfterRead: true, hasPassphrase: true }),
    ).rejects.toMatchObject({ code: "decryption" });
    // v1 key cannot decrypt
    await expect(
      decryptManifestV2(v1, id, enc, { burnAfterRead: true, hasPassphrase: true }),
    ).rejects.toMatchObject({ code: "decryption" });
    // Wrong passphrase cannot decrypt
    await expect(
      decryptManifestV2(v2WrongPass, id, enc, { burnAfterRead: true, hasPassphrase: true }),
    ).rejects.toMatchObject({ code: "decryption" });
    // Passphrase alone with wrong link key cannot decrypt
    await expect(
      decryptManifestV2(v2WrongKey, id, enc, { burnAfterRead: true, hasPassphrase: true }),
    ).rejects.toMatchObject({ code: "decryption" });
  });

  it("binds burnAfterRead and hasPassphrase into v2 manifest and chunk AAD", async () => {
    const keys = await deriveKeysV2(key, id);
    const m = manifestV2({ burnAfterRead: true, hasPassphrase: false });
    const encM = await encryptManifestV2(keys, m);
    expect(
      await decryptManifestV2(keys, id, encM, { burnAfterRead: true, hasPassphrase: false }),
    ).toEqual(m);
    // Flipping burnAfterRead in AAD must fail authentication
    await expect(
      decryptManifestV2(keys, id, encM, { burnAfterRead: false, hasPassphrase: false }),
    ).rejects.toMatchObject({ code: "decryption" });
    // Flipping hasPassphrase in AAD must fail authentication
    await expect(
      decryptManifestV2(keys, id, encM, { burnAfterRead: true, hasPassphrase: true }),
    ).rejects.toMatchObject({ code: "decryption" });

    const encChunk = await encryptChunkV2(keys, id, 0, new Uint8Array([9, 8, 7]), {
      burnAfterRead: true,
      hasPassphrase: false,
    });
    expect([
      ...(await decryptChunkV2(keys, id, 0, encChunk, {
        burnAfterRead: true,
        hasPassphrase: false,
      })),
    ]).toEqual([9, 8, 7]);
    await expect(
      decryptChunkV2(keys, id, 0, encChunk, { burnAfterRead: false, hasPassphrase: false }),
    ).rejects.toMatchObject({ code: "decryption" });
  });

  it("validates v2 manifests strictly while rejecting incomplete version=2 manifests", () => {
    const valid = manifestV2();
    expect(validateManifest(valid, id)).toEqual(valid);
    expect(PBKDF2_DEFAULT_ITERATIONS).toBeGreaterThanOrEqual(600_000);
    // Missing burnAfterRead / hasPassphrase must fail
    expect(() =>
      validateManifest(
        {
          version: 2,
          id,
          kind: "file",
          name: "a.txt",
          mime: "text/plain",
          size: 1,
          chunkCount: 1,
          chunkBytes: CHUNK_BYTES,
          ttlSeconds: 3600,
        },
        id,
      ),
    ).toThrow();
  });

  it("builds and parses approval links (#a=) and redacts secret fragments/tokens", () => {
    const secrets = generateSecretsV2();
    const withRead = buildApprovalUrl("https://send.example", {
      id: secrets.id,
      approvalToken: secrets.approvalToken,
      key: secrets.key,
      readToken: secrets.readToken,
    });
    expect(withRead).toBe(
      `https://send.example/#a=${secrets.id}.${secrets.approvalToken}.${secrets.key}.${secrets.readToken}`,
    );
    expect(parseApprovalLink(withRead, "https://send.example")).toEqual({
      id: secrets.id,
      approvalToken: secrets.approvalToken,
      key: secrets.key,
      readToken: secrets.readToken,
    });

    const withoutRead = buildApprovalUrl("https://send.example", {
      id: secrets.id,
      approvalToken: secrets.approvalToken,
      key: secrets.key,
    });
    expect(parseApprovalLink(withoutRead, "https://send.example")).toEqual({
      id: secrets.id,
      approvalToken: secrets.approvalToken,
      key: secrets.key,
    });

    const redacted = redactSecrets(
      `failed to fetch ${withRead} with Authorization: Bearer ${secrets.readToken}`,
    );
    expect(redacted).not.toContain(secrets.key);
    expect(redacted).not.toContain(secrets.approvalToken);
    expect(redacted).not.toContain(secrets.readToken);
    expect(redacted).toContain("#<redacted>");
    expect(redacted).toContain("Bearer <redacted>");
  });
});

describe("WebAuthn ES256 registration and approval signature verification", () => {
  const rpId = "send.2-38.com";
  const origin = "https://send.2-38.com";

  it("verifies ES256 WebAuthn registration and rejects wrong origin/rpId/challenge/flags", async () => {
    const challenge = encodeBase64Url(crypto.getRandomValues(new Uint8Array(32)));
    const synth = await createSyntheticPasskey(rpId, origin, challenge);
    const verified = await verifyWebAuthnRegistration({
      credentialId: synth.credIdB64,
      rawId: synth.credIdB64,
      clientDataJSON: synth.clientDataJSONB64,
      attestationObject: synth.attestationObjectB64,
      expectedChallenge: challenge,
      expectedOrigin: origin,
      expectedRpId: rpId,
    });
    expect(verified.credentialId).toBe(synth.credIdB64);
    expect(verified.publicKeySpki).toBe(synth.spkiB64);
    expect(verified.keyFingerprint).toBe(await computeKeyFingerprint(synth.spkiB64));
    expect(verified.signCount).toBe(0);

    // Wrong origin
    await expect(
      verifyWebAuthnRegistration({
        credentialId: synth.credIdB64,
        rawId: synth.credIdB64,
        clientDataJSON: synth.clientDataJSONB64,
        attestationObject: synth.attestationObjectB64,
        expectedChallenge: challenge,
        expectedOrigin: "https://evil.example",
        expectedRpId: rpId,
      }),
    ).rejects.toThrow();

    // Wrong rpId
    await expect(
      verifyWebAuthnRegistration({
        credentialId: synth.credIdB64,
        rawId: synth.credIdB64,
        clientDataJSON: synth.clientDataJSONB64,
        attestationObject: synth.attestationObjectB64,
        expectedChallenge: challenge,
        expectedOrigin: origin,
        expectedRpId: "evil.example",
      }),
    ).rejects.toThrow();
  });

  it("binds canonical approval payload to WebAuthn challenge and rejects any tampering", async () => {
    const regChallenge = encodeBase64Url(crypto.getRandomValues(new Uint8Array(32)));
    const synth = await createSyntheticPasskey(rpId, origin, regChallenge);
    const payload = buildApprovalSigningPayload({
      id,
      manifestSha256: key,
      chunksRootSha256: key,
      chunkCount: 1,
      cipherBytes: 40,
      ttlSeconds: 3600,
      burnAfterRead: true,
      hasPassphrase: false,
      expiresAt: 1_800_000_000_000,
      approvalNonce: salt,
    });
    const challenge = await computeApprovalChallenge(payload);
    const assertion = await signSyntheticAssertion(synth.pair.privateKey, rpId, origin, challenge, {
      signCount: 3,
    });

    const ok = await verifyWebAuthnAssertion({
      authenticatorData: assertion.authenticatorData,
      clientDataJSON: assertion.clientDataJSON,
      signature: assertion.signature,
      publicKeySpki: synth.spkiB64,
      expectedChallenge: challenge,
      expectedOrigin: origin,
      expectedRpId: rpId,
    });
    expect(ok.valid).toBe(true);
    expect(ok.signCount).toBe(3);
    expect(ok.keyFingerprint).toBe(await computeKeyFingerprint(synth.spkiB64));

    // Tampered burnAfterRead in payload changes challenge -> verification fails
    const tamperedChallenge = await computeApprovalChallenge({
      ...payload,
      burnAfterRead: false,
    });
    const badPayload = await verifyWebAuthnAssertion({
      authenticatorData: assertion.authenticatorData,
      clientDataJSON: assertion.clientDataJSON,
      signature: assertion.signature,
      publicKeySpki: synth.spkiB64,
      expectedChallenge: tamperedChallenge,
      expectedOrigin: origin,
      expectedRpId: rpId,
    });
    expect(badPayload.valid).toBe(false);

    // Missing UV flag (only UP=0x01) -> verification fails
    const noUv = await signSyntheticAssertion(synth.pair.privateKey, rpId, origin, challenge, {
      flags: 0x01,
    });
    const noUvResult = await verifyWebAuthnAssertion({
      ...noUv,
      publicKeySpki: synth.spkiB64,
      expectedChallenge: challenge,
      expectedOrigin: origin,
      expectedRpId: rpId,
    });
    expect(noUvResult.valid).toBe(false);

    // DER <-> raw P256 roundtrip rejects trailing bytes
    const raw = crypto.getRandomValues(new Uint8Array(64));
    const der = rawToDerP256(raw);
    expect(derToRawP256(der)).toEqual(raw);
    expect(() => derToRawP256(concatBytes(der, new Uint8Array([0])))).toThrow();
  });
});
