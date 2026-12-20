import { readFileSync } from "node:fs";
import { afterEach, describe, expect, it } from "vitest";
import {
  deriveKeysV2,
  encodeBase64Url,
  encryptChunkV2,
  encryptManifestV2,
  generatePassphraseSalt,
  generateSecretsV2,
  hashSecret,
} from "../src/client/crypto";
import {
  CHUNK_BYTES,
  ENVELOPE_OVERHEAD,
  type PasskeySignatureEvidence,
  PBKDF2_MIN_ITERATIONS,
} from "../src/shared/protocol";
import { rawToDerP256, verifyPasskeySignatureEvidence } from "../src/shared/webauthn";
import { ORIGIN, startWorker } from "./worker/harness";

const RP_ID = new URL(ORIGIN).hostname;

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

async function buildRegistrationResponse(challenge: string, origin = ORIGIN, rpId = RP_ID) {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
    "sign",
    "verify",
  ]);
  const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const coseKey = cborMap([
    [cborUint(0, 1), cborUint(0, 2)],
    [cborUint(0, 3), cborNegInt(-7)],
    [cborNegInt(-1), cborUint(0, 1)],
    [cborNegInt(-2), cborBytes(rawPub.slice(1, 33))],
    [cborNegInt(-3), cborBytes(rawPub.slice(33, 65))],
  ]);
  const credId = crypto.getRandomValues(new Uint8Array(32));
  const credIdB64 = encodeBase64Url(credId);
  const rpIdHash = new Uint8Array(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(rpId)),
  );
  const authData = concatBytes(
    rpIdHash,
    new Uint8Array([0x45]),
    new Uint8Array(4),
    new Uint8Array(16),
    new Uint8Array([0, 32]),
    credId,
    coseKey,
  );
  const attestationObject = cborMap([
    [cborText("fmt"), cborText("none")],
    [cborText("attStmt"), cborMap([])],
    [cborText("authData"), cborBytes(authData)],
  ]);
  const clientDataJSON = new TextEncoder().encode(
    JSON.stringify({ type: "webauthn.create", challenge, origin, crossOrigin: false }),
  );
  return {
    pair,
    credentialId: credIdB64,
    dto: {
      id: credIdB64,
      rawId: credIdB64,
      type: "public-key",
      response: {
        clientDataJSON: encodeBase64Url(clientDataJSON),
        attestationObject: encodeBase64Url(attestationObject),
        transports: ["internal"],
      },
    },
  };
}

async function buildAssertionResponse(
  credentialId: string,
  privateKey: CryptoKey,
  challenge: string,
  opts: { origin?: string; rpId?: string; flags?: number; signCount?: number } = {},
) {
  const origin = opts.origin ?? ORIGIN;
  const rpId = opts.rpId ?? RP_ID;
  const count = opts.signCount ?? 1;
  const rpIdHash = new Uint8Array(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(rpId)),
  );
  const authenticatorData = concatBytes(
    rpIdHash,
    new Uint8Array([opts.flags ?? 0x05]),
    new Uint8Array([
      (count >>> 24) & 0xff,
      (count >>> 16) & 0xff,
      (count >>> 8) & 0xff,
      count & 0xff,
    ]),
  );
  const clientDataJSON = new TextEncoder().encode(
    JSON.stringify({ type: "webauthn.get", challenge, origin, crossOrigin: false }),
  );
  const clientDataHash = new Uint8Array(await crypto.subtle.digest("SHA-256", clientDataJSON));
  const rawSig = new Uint8Array(
    await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      privateKey,
      concatBytes(authenticatorData, clientDataHash),
    ),
  );
  return {
    id: credentialId,
    rawId: credentialId,
    type: "public-key",
    response: {
      authenticatorData: encodeBase64Url(authenticatorData),
      clientDataJSON: encodeBase64Url(clientDataJSON),
      signature: encodeBase64Url(rawToDerP256(rawSig)),
    },
  };
}

describe("send v2 Worker with real D1 and R2", () => {
  let active: Awaited<ReturnType<typeof startWorker>> | undefined;
  afterEach(async () => {
    await active?.mf.dispose();
    active = undefined;
  });

  async function api(
    path: string,
    init: {
      method?: string;
      token?: string;
      body?: string | Uint8Array;
      headers?: Record<string, string>;
    } = {},
  ) {
    if (!active) throw new Error("worker not started");
    const method = init.method ?? "GET";
    const headers: Record<string, string> = {
      "CF-Connecting-IP": "203.0.113.20",
      ...(method !== "GET" && method !== "HEAD" ? { Origin: ORIGIN } : {}),
      ...(init.token ? { Authorization: `Bearer ${init.token}` } : {}),
      ...init.headers,
    };
    return active.mf.dispatchFetch(`${ORIGIN}${path}`, {
      method,
      headers,
      body: init.body,
    });
  }

  it("enforces Trusted Types, HSTS, strict CSP, and no CORS on served responses", async () => {
    active = await startWorker();
    for (const path of ["/", "/api/health", "/SKILL.md", "/.well-known/mcp.json"]) {
      const res = await api(path);
      expect(res.status).toBe(200);
      expect(res.headers.get("Content-Security-Policy")).toContain(
        "require-trusted-types-for 'script'",
      );
      expect(res.headers.get("Strict-Transport-Security")).toContain("max-age=");
      expect(res.headers.get("Cache-Control")).toContain("no-store");
      expect(res.headers.get("Referrer-Policy")).toBe("no-referrer");
      expect(res.headers.get("X-Content-Type-Options")).toBe("nosniff");
      expect(res.headers.get("X-Frame-Options")).toBe("DENY");
      expect(res.headers.has("Access-Control-Allow-Origin")).toBe(false);
    }
  });

  it("handles burn-after-read atomically without burning on metadata inspect, and leaves permanent 0-byte R2 fence", async () => {
    active = await startWorker();
    const secrets = generateSecretsV2();
    const salt = generatePassphraseSalt();
    const keys = await deriveKeysV2(secrets.key, secrets.id, {
      passphrase: "secret-passphrase",
      salt,
      iterations: 100_000,
    });
    const plain = new TextEncoder().encode("burn-once-secret-payload");
    const manifest = {
      version: 2 as const,
      id: secrets.id,
      kind: "text" as const,
      name: "burn.txt",
      mime: "text/plain;charset=utf-8",
      size: plain.length,
      chunkCount: 1,
      chunkBytes: CHUNK_BYTES,
      ttlSeconds: 3600 as const,
      burnAfterRead: true,
      hasPassphrase: true,
    };
    const encManifest = encodeBase64Url(await encryptManifestV2(keys, manifest));
    const encChunk = await encryptChunkV2(keys, secrets.id, 0, plain, {
      burnAfterRead: true,
      hasPassphrase: true,
    });

    const createRes = await api("/api/transfers", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        id: secrets.id,
        readTokenHash: await hashSecret(secrets.readToken),
        manageTokenHash: await hashSecret(secrets.manageToken),
        encryptedManifest: encManifest,
        cipherBytes: plain.length + ENVELOPE_OVERHEAD,
        chunkCount: 1,
        ttlSeconds: 3600,
        version: 2,
        burnAfterRead: true,
        passphraseSalt: salt,
        passphraseIterations: PBKDF2_MIN_ITERATIONS,
      }),
    });
    expect(createRes.status).toBe(201);

    const putRes = await api(`/api/transfers/${secrets.id}/chunks/0`, {
      method: "PUT",
      token: secrets.manageToken,
      headers: { "Content-Type": "application/octet-stream" },
      body: encChunk,
    });
    expect(putRes.status).toBe(201);
    const chunkRow = await active.db
      .prepare("SELECT object_key FROM chunks WHERE transfer_id = ?")
      .bind(secrets.id)
      .first<{ object_key: string }>();
    expect(chunkRow?.object_key).toBeTruthy();

    const compRes = await api(`/api/transfers/${secrets.id}/complete`, {
      method: "POST",
      token: secrets.manageToken,
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    expect(compRes.status).toBe(200);

    // Metadata inspect can be called multiple times (e.g., wrong passphrase retry) without burning!
    for (let i = 0; i < 3; i++) {
      const metaRes = await api(`/api/transfers/${secrets.id}`, { token: secrets.readToken });
      expect(metaRes.status).toBe(200);
      const meta = (await metaRes.json()) as Record<string, unknown>;
      expect(meta.burnAfterRead).toBe(true);
      expect(meta.passphraseSalt).toBe(salt);
    }

    // Direct chunk read without burn claim token is rejected with 404
    const unclaimedChunk = await api(`/api/transfers/${secrets.id}/chunks/0`, {
      token: secrets.readToken,
    });
    expect(unclaimedChunk.status).toBe(404);

    // Concurrent burn claims: exactly ONE succeeds, second gets 404
    const [claimA, claimB] = await Promise.all([
      api(`/api/transfers/${secrets.id}/claim`, {
        method: "POST",
        token: secrets.readToken,
        headers: { "Content-Type": "application/json" },
        body: "{}",
      }),
      api(`/api/transfers/${secrets.id}/claim`, {
        method: "POST",
        token: secrets.readToken,
        headers: { "Content-Type": "application/json" },
        body: "{}",
      }),
    ]);
    const statuses = [claimA.status, claimB.status].sort();
    expect(statuses).toEqual([200, 404]);
    const winner = claimA.status === 200 ? claimA : claimB;
    const { claimToken } = (await winner.json()) as { claimToken: string };
    expect(claimToken).toMatch(/^[A-Za-z0-9_-]{43}$/);

    // Subsequent metadata read is now 404
    expect((await api(`/api/transfers/${secrets.id}`, { token: secrets.readToken })).status).toBe(
      404,
    );

    // Winner downloads chunk 0 successfully
    const chunkRes = await api(`/api/transfers/${secrets.id}/chunks/0`, {
      token: secrets.readToken,
      headers: { "X-Send-Claim": claimToken },
    });
    expect(chunkRes.status).toBe(200);
    expect(new Uint8Array(await chunkRes.arrayBuffer())).toEqual(encChunk);

    // Second chunk read is 404
    expect(
      (
        await api(`/api/transfers/${secrets.id}/chunks/0`, {
          token: secrets.readToken,
          headers: { "X-Send-Claim": claimToken },
        })
      ).status,
    ).toBe(404);

    // Run cleanup and verify permanent 0-byte fence in R2 + quota released to 0
    await active.mf.dispatchFetch(`${ORIGIN}/__test/cleanup`);
    const fenced = await active.bucket.head(chunkRow!.object_key);
    expect(fenced?.size).toBe(0);
    expect(fenced?.customMetadata?.sendLeaseFence).toBe("1");
    const quota = await active.db
      .prepare("SELECT reserved_bytes FROM storage_quota WHERE singleton = 1")
      .first<{ reserved_bytes: number }>();
    expect(quota?.reserved_bytes).toBe(0);
  });

  it("enforces agent pending_approval -> passkey WebAuthn ES256 sign -> ready -> recipient verification", async () => {
    active = await startWorker();

    // 1. Register passkey (no email required)
    const regOptRes = await api("/api/passkeys/register/options", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ label: "Kan MacBook" }),
    });
    expect(regOptRes.status).toBe(200);
    const regOpt = (await regOptRes.json()) as {
      challengeId: string;
      options: { challenge: string; rp: { id: string } };
    };
    const passkey = await buildRegistrationResponse(regOpt.options.challenge);
    const regVerifyRes = await api("/api/passkeys/register/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ challengeId: regOpt.challengeId, response: passkey.dto }),
    });
    expect(regVerifyRes.status).toBe(201);
    const registered = (await regVerifyRes.json()) as {
      credentialId: string;
      keyFingerprint: string;
      label: string;
    };
    expect(registered.credentialId).toBe(passkey.credentialId);
    expect(registered.keyFingerprint).toMatch(/^sha256:/);

    // 2. Agent creates transfer with requireApproval: true
    const secrets = generateSecretsV2();
    const keys = await deriveKeysV2(secrets.key, secrets.id);
    const plain = new TextEncoder().encode("agent-prepared-secret");
    const manifest = {
      version: 2 as const,
      id: secrets.id,
      kind: "text" as const,
      name: "env.txt",
      mime: "text/plain;charset=utf-8",
      size: plain.length,
      chunkCount: 1,
      chunkBytes: CHUNK_BYTES,
      ttlSeconds: 3600 as const,
      burnAfterRead: false,
      hasPassphrase: false,
    };
    const encManifest = encodeBase64Url(await encryptManifestV2(keys, manifest));
    const encChunk = await encryptChunkV2(keys, secrets.id, 0, plain, {
      burnAfterRead: false,
      hasPassphrase: false,
    });

    const createRes = await api("/api/transfers", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        id: secrets.id,
        readTokenHash: await hashSecret(secrets.readToken),
        manageTokenHash: await hashSecret(secrets.manageToken),
        encryptedManifest: encManifest,
        cipherBytes: plain.length + ENVELOPE_OVERHEAD,
        chunkCount: 1,
        ttlSeconds: 3600,
        version: 2,
        burnAfterRead: false,
        requireApproval: true,
        approvalTokenHash: await hashSecret(secrets.approvalToken),
        approvalTtlSeconds: 900,
      }),
    });
    expect(createRes.status).toBe(201);

    expect(
      (
        await api(`/api/transfers/${secrets.id}/chunks/0`, {
          method: "PUT",
          token: secrets.manageToken,
          headers: { "Content-Type": "application/octet-stream" },
          body: encChunk,
        })
      ).status,
    ).toBe(201);

    const compRes = await api(`/api/transfers/${secrets.id}/complete`, {
      method: "POST",
      token: secrets.manageToken,
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    expect(compRes.status).toBe(200);
    const compJson = (await compRes.json()) as {
      state: string;
      manifestSha256: string;
      chunksRootSha256: string;
    };
    expect(compJson.state).toBe("pending_approval");

    // 3. While pending_approval, readToken MUST get 404 for both metadata and chunk!
    expect((await api(`/api/transfers/${secrets.id}`, { token: secrets.readToken })).status).toBe(
      404,
    );
    expect(
      (await api(`/api/transfers/${secrets.id}/chunks/0`, { token: secrets.readToken })).status,
    ).toBe(404);

    // Manage endpoint reports pending_approval
    const mgmtBefore = (await (
      await api(`/api/transfers/${secrets.id}/manage`, { token: secrets.manageToken })
    ).json()) as { state: string };
    expect(mgmtBefore.state).toBe("pending_approval");

    // 4. Approval page fetches approval metadata with approvalToken
    const apprMetaRes = await api(`/api/transfers/${secrets.id}/approval`, {
      token: secrets.approvalToken,
    });
    expect(apprMetaRes.status).toBe(200);
    const apprMeta = (await apprMetaRes.json()) as {
      manifestSha256: string;
      chunksRootSha256: string;
      expiresAt: number;
    };
    expect(apprMeta.manifestSha256).toBe(compJson.manifestSha256);
    expect(apprMeta.chunksRootSha256).toBe(compJson.chunksRootSha256);

    // 5. Request approval signing challenge
    const optRes = await api(`/api/transfers/${secrets.id}/approval/options`, {
      method: "POST",
      token: secrets.approvalToken,
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    expect(optRes.status).toBe(200);
    const optJson = (await optRes.json()) as {
      challengeId: string;
      options: { challenge: string };
    };

    // Tampered assertion (wrong challenge) must fail and leave transfer unapproved
    const badAssert = await buildAssertionResponse(
      passkey.credentialId,
      passkey.pair.privateKey,
      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    );
    const badVerify = await api(`/api/transfers/${secrets.id}/approval/verify`, {
      method: "POST",
      token: secrets.approvalToken,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ challengeId: optJson.challengeId, response: badAssert }),
    });
    expect(badVerify.status).toBe(400);
    expect((await api(`/api/transfers/${secrets.id}`, { token: secrets.readToken })).status).toBe(
      404,
    );

    // Fresh challenge + valid ES256 assertion approves transfer!
    const opt2Res = await api(`/api/transfers/${secrets.id}/approval/options`, {
      method: "POST",
      token: secrets.approvalToken,
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    const opt2 = (await opt2Res.json()) as {
      challengeId: string;
      options: { challenge: string };
    };
    const goodAssert = await buildAssertionResponse(
      passkey.credentialId,
      passkey.pair.privateKey,
      opt2.options.challenge,
      { signCount: 1 },
    );
    const verifyRes = await api(`/api/transfers/${secrets.id}/approval/verify`, {
      method: "POST",
      token: secrets.approvalToken,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ challengeId: opt2.challengeId, response: goodAssert }),
    });
    expect(verifyRes.status).toBe(200);

    // 6. Now readToken succeeds and recipient independently verifies passkey signature!
    const readRes = await api(`/api/transfers/${secrets.id}`, { token: secrets.readToken });
    expect(readRes.status).toBe(200);
    const record = (await readRes.json()) as {
      id: string;
      manifestSha256: string;
      chunksRootSha256: string;
      chunkCount: number;
      cipherBytes: number;
      ttlSeconds: 3600;
      burnAfterRead: boolean;
      passphraseSalt: string | null;
      expiresAt: number;
      signature: PasskeySignatureEvidence;
    };
    const clientCheck = await verifyPasskeySignatureEvidence({
      evidence: record.signature,
      id: record.id,
      manifestSha256: record.manifestSha256,
      chunksRootSha256: record.chunksRootSha256,
      chunkCount: record.chunkCount,
      cipherBytes: record.cipherBytes,
      ttlSeconds: record.ttlSeconds,
      burnAfterRead: record.burnAfterRead,
      hasPassphrase: record.passphraseSalt !== null,
      expiresAt: record.expiresAt,
      expectedOrigin: ORIGIN,
    });
    expect(clientCheck.signed).toBe(true);
    expect(clientCheck.verified).toBe(true);
    expect(clientCheck.keyFingerprint).toBe(registered.keyFingerprint);
    expect(clientCheck.label).toBe("Kan MacBook");
  });

  it("immediately revokes, fences R2 chunks with 0-byte permanent fence, and releases quota on approval rejection", async () => {
    active = await startWorker();
    const secrets = generateSecretsV2();
    const keys = await deriveKeysV2(secrets.key, secrets.id);
    const plain = new TextEncoder().encode("rejected-secret");
    const encManifest = encodeBase64Url(
      await encryptManifestV2(keys, {
        version: 2,
        id: secrets.id,
        kind: "text",
        name: "reject.txt",
        mime: "text/plain",
        size: plain.length,
        chunkCount: 1,
        chunkBytes: CHUNK_BYTES,
        ttlSeconds: 3600,
        burnAfterRead: false,
        hasPassphrase: false,
      }),
    );
    const encChunk = await encryptChunkV2(keys, secrets.id, 0, plain, {
      burnAfterRead: false,
      hasPassphrase: false,
    });

    await api("/api/transfers", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        id: secrets.id,
        readTokenHash: await hashSecret(secrets.readToken),
        manageTokenHash: await hashSecret(secrets.manageToken),
        encryptedManifest: encManifest,
        cipherBytes: plain.length + ENVELOPE_OVERHEAD,
        chunkCount: 1,
        ttlSeconds: 3600,
        version: 2,
        requireApproval: true,
        approvalTokenHash: await hashSecret(secrets.approvalToken),
      }),
    });
    await api(`/api/transfers/${secrets.id}/chunks/0`, {
      method: "PUT",
      token: secrets.manageToken,
      headers: { "Content-Type": "application/octet-stream" },
      body: encChunk,
    });
    const chunkRow = await active.db
      .prepare("SELECT object_key FROM chunks WHERE transfer_id = ?")
      .bind(secrets.id)
      .first<{ object_key: string }>();
    await api(`/api/transfers/${secrets.id}/complete`, {
      method: "POST",
      token: secrets.manageToken,
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });

    const rejectRes = await api(`/api/transfers/${secrets.id}/approval/reject`, {
      method: "POST",
      token: secrets.approvalToken,
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    expect(rejectRes.status).toBe(200);

    // Immediately fenced in R2 and quota released
    const head = await active.bucket.head(chunkRow!.object_key);
    expect(head?.size).toBe(0);
    expect(head?.customMetadata?.sendLeaseFence).toBe("1");
    const quota = await active.db
      .prepare("SELECT reserved_bytes FROM storage_quota WHERE singleton = 1")
      .first<{ reserved_bytes: number }>();
    expect(quota?.reserved_bytes).toBe(0);

    // Manage reports revoked and read returns 404
    const mgmt = (await (
      await api(`/api/transfers/${secrets.id}/manage`, { token: secrets.manageToken })
    ).json()) as { state: string };
    expect(mgmt.state).toBe("revoked");
    expect((await api(`/api/transfers/${secrets.id}`, { token: secrets.readToken })).status).toBe(
      404,
    );
  });

  it("serves /SKILL.md, /.well-known/mcp.json, and read-only /mcp with SEP-2640 skills/list and skills/get", async () => {
    active = await startWorker();
    const expectedSkill = readFileSync("skills/send/SKILL.md", "utf8");

    const skillRes = await api("/SKILL.md");
    expect(skillRes.status).toBe(200);
    expect(skillRes.headers.get("Content-Type")).toContain("text/markdown");
    expect(await skillRes.text()).toBe(expectedSkill);

    const wellKnownRes = await api("/.well-known/mcp.json");
    expect(wellKnownRes.status).toBe(200);
    const wellKnown = (await wellKnownRes.json()) as Record<string, unknown>;
    expect(wellKnown.endpoint).toBe(`${ORIGIN}/mcp`);
    expect(wellKnown.skillUrl).toBe(`${ORIGIN}/SKILL.md`);

    // Native MCP clients POST /mcp without an Origin header
    const mcpCall = async (body: unknown) =>
      active!.mf.dispatchFetch(`${ORIGIN}/mcp`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });

    const initRes = await mcpCall({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
    expect(initRes.status).toBe(200);
    expect(initRes.headers.has("Access-Control-Allow-Origin")).toBe(false);

    const toolsRes = await mcpCall({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} });
    const toolsJson = (await toolsRes.json()) as { result: { tools: Array<{ name: string }> } };
    expect(toolsJson.result.tools.map((t) => t.name)).toContain("get_service_info");
    expect(toolsJson.result.tools.map((t) => t.name)).toContain("verify_passkey_signature");

    const skillsListRes = await mcpCall({
      jsonrpc: "2.0",
      id: 3,
      method: "skills/list",
      params: {},
    });
    const skillsList = (await skillsListRes.json()) as {
      result: { skills: Array<{ name: string; uri: string }> };
    };
    expect(skillsList.result.skills[0]?.name).toBe("send");
    expect(skillsList.result.skills[0]?.uri).toBe("skill://send/SKILL.md");

    const skillsGetRes = await mcpCall({
      jsonrpc: "2.0",
      id: 4,
      method: "skills/get",
      params: { name: "send" },
    });
    const skillsGet = (await skillsGetRes.json()) as { result: { skill: { content: string } } };
    expect(skillsGet.result.skill.content).toBe(expectedSkill);

    const resRead = await mcpCall({
      jsonrpc: "2.0",
      id: 5,
      method: "resources/read",
      params: { uri: "skill://send/SKILL.md" },
    });
    const resReadJson = (await resRead.json()) as {
      result: { contents: Array<{ text: string }> };
    };
    expect(resReadJson.result.contents[0]?.text).toBe(expectedSkill);

    // GET /mcp -> 405
    expect((await api("/mcp")).status).toBe(405);
    // Cross-site POST /mcp -> 403
    const crossSite = await active.mf.dispatchFetch(`${ORIGIN}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Sec-Fetch-Site": "cross-site",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 6, method: "ping" }),
    });
    expect(crossSite.status).toBe(403);
  });
});
