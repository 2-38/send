import type {
  ApprovalLink,
  ApprovalRecord,
  ApprovalSigningPayload,
  PasskeySignatureEvidence,
} from "../shared/protocol";
import { computeApprovalChallenge } from "../shared/webauthn";
import { decodeBase64Url, encodeBase64Url } from "./encoding";
import { apiOrigin, invalidResponse, readJson, request } from "./http";

function toArrayBuffer(base64url: string): ArrayBuffer {
  const bytes = decodeBase64Url(base64url, undefined, 65_536);
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
}

export function isPasskeySupported(): boolean {
  if (typeof window === "undefined" || typeof window.PublicKeyCredential === "undefined") {
    return false;
  }
  return window.location.protocol === "https:" || window.location.hostname === "localhost";
}

export interface RegisteredPasskey {
  credentialId: string;
  label: string;
  keyFingerprint: string;
  createdAt: number;
}

export async function registerPasskey(label?: string): Promise<RegisteredPasskey> {
  if (!isPasskeySupported()) {
    throw new Error("この環境ではパスキーを利用できません（HTTPS または localhost が必要です）。");
  }
  const origin = apiOrigin();
  const rawOptions = (await readJson(
    await request(
      origin,
      "/api/passkeys/register/options",
      "POST",
      200,
      undefined,
      JSON.stringify(label ? { label } : {}),
      "application/json",
    ),
  )) as {
    challengeId: string;
    options: {
      challenge: string;
      rp: { id: string; name: string };
      user: { id: string; name: string; displayName: string };
      pubKeyCredParams: Array<{ type: "public-key"; alg: number }>;
      authenticatorSelection: AuthenticatorSelectionCriteria;
      attestation: AttestationConveyancePreference;
      timeout: number;
    };
  };

  let credential: PublicKeyCredential | null;
  try {
    credential = (await navigator.credentials.create({
      publicKey: {
        challenge: toArrayBuffer(rawOptions.options.challenge),
        rp: rawOptions.options.rp,
        user: {
          id: toArrayBuffer(rawOptions.options.user.id),
          name: rawOptions.options.user.name,
          displayName: rawOptions.options.user.displayName,
        },
        pubKeyCredParams: rawOptions.options.pubKeyCredParams,
        authenticatorSelection: rawOptions.options.authenticatorSelection,
        attestation: rawOptions.options.attestation,
        timeout: rawOptions.options.timeout,
      },
    })) as PublicKeyCredential | null;
  } catch (error) {
    if (error instanceof DOMException && error.name === "NotAllowedError") {
      throw new Error("パスキーの作成がキャンセルされました。");
    }
    throw new Error("パスキーを作成できませんでした。");
  }
  if (!credential || !(credential.response instanceof AuthenticatorAttestationResponse)) {
    throw new Error("パスキーを作成できませんでした。");
  }

  const attestation = credential.response;
  const verifyPayload = {
    challengeId: rawOptions.challengeId,
    response: {
      id: credential.id,
      rawId: encodeBase64Url(new Uint8Array(credential.rawId)),
      type: credential.type,
      response: {
        clientDataJSON: encodeBase64Url(new Uint8Array(attestation.clientDataJSON)),
        attestationObject: encodeBase64Url(new Uint8Array(attestation.attestationObject)),
        transports: attestation.getTransports ? attestation.getTransports() : [],
      },
    },
  };

  const registered = (await readJson(
    await request(
      origin,
      "/api/passkeys/register/verify",
      "POST",
      201,
      undefined,
      JSON.stringify(verifyPayload),
      "application/json",
    ),
  )) as RegisteredPasskey;
  return registered;
}

export async function signAndApproveTransfer(
  link: ApprovalLink,
  approval: ApprovalRecord,
): Promise<{ id: string; state: "ready"; expiresAt: number; signature: PasskeySignatureEvidence }> {
  if (!isPasskeySupported()) {
    throw new Error("この環境ではパスキーを利用できません（HTTPS または localhost が必要です）。");
  }
  const origin = apiOrigin();
  const rawOptions = (await readJson(
    await request(
      origin,
      `/api/transfers/${link.id}/approval/options`,
      "POST",
      200,
      link.approvalToken,
      "{}",
      "application/json",
    ),
  )) as {
    challengeId: string;
    signingPayload: ApprovalSigningPayload;
    options: {
      challenge: string;
      rpId: string;
      userVerification: UserVerificationRequirement;
      timeout: number;
    };
  };

  // Client-side verification BEFORE prompting passkey: confirm challenge binds exact approved payload.
  const sp = rawOptions.signingPayload;
  if (
    !sp ||
    sp.id !== approval.id ||
    sp.manifestSha256 !== approval.manifestSha256 ||
    sp.chunksRootSha256 !== approval.chunksRootSha256 ||
    sp.chunkCount !== approval.chunkCount ||
    sp.cipherBytes !== approval.cipherBytes ||
    sp.burnAfterRead !== approval.burnAfterRead ||
    sp.hasPassphrase !== (approval.passphraseSalt !== null) ||
    sp.expiresAt !== approval.expiresAt
  ) {
    throw invalidResponse();
  }
  const expectedChallenge = await computeApprovalChallenge(sp);
  if (expectedChallenge !== rawOptions.options.challenge) {
    throw invalidResponse();
  }

  let credential: PublicKeyCredential | null;
  try {
    credential = (await navigator.credentials.get({
      publicKey: {
        challenge: toArrayBuffer(rawOptions.options.challenge),
        rpId: rawOptions.options.rpId,
        userVerification: rawOptions.options.userVerification,
        allowCredentials: [],
        timeout: rawOptions.options.timeout,
      },
    })) as PublicKeyCredential | null;
  } catch (error) {
    if (error instanceof DOMException && error.name === "NotAllowedError") {
      throw new Error("パスキー認証がキャンセルされました。");
    }
    throw new Error("パスキーでの署名に失敗しました。登録済みのパスキーがあるか確認してください。");
  }
  if (!credential || !(credential.response instanceof AuthenticatorAssertionResponse)) {
    throw new Error("パスキーでの署名に失敗しました。");
  }

  const assertion = credential.response;
  const verifyPayload = {
    challengeId: rawOptions.challengeId,
    response: {
      id: credential.id,
      rawId: encodeBase64Url(new Uint8Array(credential.rawId)),
      type: credential.type,
      response: {
        authenticatorData: encodeBase64Url(new Uint8Array(assertion.authenticatorData)),
        clientDataJSON: encodeBase64Url(new Uint8Array(assertion.clientDataJSON)),
        signature: encodeBase64Url(new Uint8Array(assertion.signature)),
        ...(assertion.userHandle
          ? { userHandle: encodeBase64Url(new Uint8Array(assertion.userHandle)) }
          : {}),
      },
    },
  };

  return (await readJson(
    await request(
      origin,
      `/api/transfers/${link.id}/approval/verify`,
      "POST",
      200,
      link.approvalToken,
      JSON.stringify(verifyPayload),
      "application/json",
    ),
  )) as { id: string; state: "ready"; expiresAt: number; signature: PasskeySignatureEvidence };
}
