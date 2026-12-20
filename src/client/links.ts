import type { ApprovalLink, ManageLink, ReadLink } from "../shared/protocol";
import { assertId, assertSecret } from "./encoding";

export function currentOrigin(): string | undefined {
  return typeof window !== "undefined" ? window.location.origin : undefined;
}

function canonicalOrigin(origin: string): string {
  const url = new URL(origin);
  if (
    !["https:", "http:"].includes(url.protocol) ||
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    url.pathname !== "/" ||
    origin.replace(/\/$/, "") !== url.origin
  )
    throw invalid();
  return url.origin;
}

function parts(input: string, kind: "r" | "m" | "a", expectedOrigin = currentOrigin()): string[] {
  try {
    const url = new URL(input, expectedOrigin);
    if (
      !["https:", "http:"].includes(url.protocol) ||
      url.username ||
      url.password ||
      input !== `${url.origin}/${url.hash}` ||
      url.search ||
      url.pathname !== "/" ||
      (expectedOrigin && url.origin !== canonicalOrigin(expectedOrigin))
    )
      throw invalid();
    const prefix = `#${kind}=`;
    if (!url.hash.startsWith(prefix)) throw invalid();
    const values = url.hash.slice(prefix.length).split(".");
    const validLengths = kind === "r" ? [3] : kind === "m" ? [2] : [3, 4];
    if (!validLengths.includes(values.length)) throw invalid();
    assertId(values[0] ?? "");
    for (const value of values.slice(1)) assertSecret(value);
    return values;
  } catch {
    throw invalid();
  }
}

export function parseReadLink(url: string, expectedOrigin?: string): ReadLink {
  const [id, readToken, key] = parts(url, "r", expectedOrigin);
  if (!id || !readToken || !key) throw invalid();
  return { id, readToken, key };
}

export function parseManageLink(url: string, expectedOrigin?: string): ManageLink {
  const [id, manageToken] = parts(url, "m", expectedOrigin);
  if (!id || !manageToken) throw invalid();
  return { id, manageToken };
}

export function parseApprovalLink(url: string, expectedOrigin?: string): ApprovalLink {
  const [id, approvalToken, key, readToken] = parts(url, "a", expectedOrigin);
  if (!id || !approvalToken || !key) throw invalid();
  return readToken ? { id, approvalToken, key, readToken } : { id, approvalToken, key };
}

export function buildReadUrl(origin: string, link: ReadLink): string {
  assertId(link.id);
  assertSecret(link.readToken);
  assertSecret(link.key);
  return `${canonicalOrigin(origin)}/#r=${link.id}.${link.readToken}.${link.key}`;
}

export function buildManageUrl(origin: string, link: ManageLink): string {
  assertId(link.id);
  assertSecret(link.manageToken);
  return `${canonicalOrigin(origin)}/#m=${link.id}.${link.manageToken}`;
}

export function buildApprovalUrl(origin: string, link: ApprovalLink): string {
  assertId(link.id);
  assertSecret(link.approvalToken);
  assertSecret(link.key);
  if (link.readToken !== undefined) {
    assertSecret(link.readToken);
    return `${canonicalOrigin(origin)}/#a=${link.id}.${link.approvalToken}.${link.key}.${link.readToken}`;
  }
  return `${canonicalOrigin(origin)}/#a=${link.id}.${link.approvalToken}.${link.key}`;
}

export function redactSecrets(input: string): string {
  return input
    .replace(/#[rma]=[A-Za-z0-9_.-]+/g, "#<redacted>")
    .replace(/Bearer\s+[A-Za-z0-9_-]{20,}/gi, "Bearer <redacted>");
}

function invalid(): Error {
  return new Error("共有リンクの形式または送信元が正しくありません。");
}
