import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

export const DEFAULT_REPOSITORY = "kandotrun/send";
export const DEFAULT_GITHUB_API_BASE = "https://api.github.com";

const ALLOWED_GITHUB_ASSET_HOSTS = new Set([
  "github.com",
  "objects.githubusercontent.com",
  "release-assets.githubusercontent.com",
  "api.github.com",
]);

function sha256Hex(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

export function isLoopbackOrigin(origin) {
  try {
    const url = new URL(origin);
    return (
      url.protocol === "http:" &&
      (url.hostname === "127.0.0.1" || url.hostname === "localhost" || url.hostname === "[::1]")
    );
  } catch {
    return false;
  }
}

function validateManifestShape(manifest, repository, label) {
  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) {
    throw new Error(`${label}: invalid JSON object`);
  }
  if (manifest.schema !== 1) {
    throw new Error(`${label}: unsupported schema (${String(manifest.schema)})`);
  }
  if (manifest.repository !== repository) {
    throw new Error(`${label}: repository mismatch (${String(manifest.repository)})`);
  }
  if (typeof manifest.commit !== "string" || !/^[0-9a-f]{40}$/.test(manifest.commit)) {
    throw new Error(`${label}: invalid commit SHA`);
  }
  if (!manifest.files || typeof manifest.files !== "object" || Array.isArray(manifest.files)) {
    throw new Error(`${label}: missing files map`);
  }
  const entries = Object.entries(manifest.files);
  if (entries.length === 0) {
    throw new Error(`${label}: empty files map`);
  }
  let hasRoot = false;
  let hasJs = false;
  for (const [path, hash] of entries) {
    if (
      typeof path !== "string" ||
      !path.startsWith("/") ||
      path.includes("..") ||
      path.includes("\\") ||
      path.includes("?") ||
      path.includes("#")
    ) {
      throw new Error(`${label}: invalid asset path (${String(path)})`);
    }
    if (typeof hash !== "string" || !/^[0-9a-f]{64}$/.test(hash)) {
      throw new Error(`${label}: invalid sha256 for ${path}`);
    }
    if (path === "/") hasRoot = true;
    if (path.endsWith(".js")) hasJs = true;
  }
  if (!hasRoot || !hasJs) {
    throw new Error(`${label}: manifest must cover "/" and at least one .js bundle`);
  }
  return manifest;
}

function auditHtmlAssets(htmlText, allowedFiles) {
  // Reject dangerous HTML constructs, inline <script> bodies, external script URLs,
  // or any script/stylesheet/modulepreload link not present in the verified manifest.
  if (/<iframe\b/i.test(htmlText)) {
    throw new Error("HTML audit failed: unexpected <iframe> detected");
  }
  if (/\bjavascript:/i.test(htmlText)) {
    throw new Error("HTML audit failed: javascript: URI detected");
  }
  if (/\son[a-z]+\s*=/i.test(htmlText)) {
    throw new Error("HTML audit failed: inline event handler detected");
  }

  const scriptTagRegex = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  let scriptCount = 0;
  for (const match of htmlText.matchAll(scriptTagRegex)) {
    scriptCount++;
    const attrs = match[1] ?? "";
    const inner = (match[2] ?? "").trim();
    if (inner.length > 0) {
      throw new Error("HTML audit failed: unexpected inline <script> detected");
    }
    const srcMatch = /\bsrc\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))/i.exec(attrs);
    const src = srcMatch?.[1] ?? srcMatch?.[2] ?? srcMatch?.[3] ?? "";
    if (!src.startsWith("/") || src.startsWith("//") || !Object.hasOwn(allowedFiles, src)) {
      throw new Error(`HTML audit failed: untrusted script src (${src || "missing"})`);
    }
  }
  if (scriptCount === 0) {
    throw new Error("HTML audit failed: expected application <script> tag not found");
  }

  const linkTagRegex = /<link\b([^>]*)>/gi;
  for (const match of htmlText.matchAll(linkTagRegex)) {
    const attrs = match[1] ?? "";
    const relMatch = /\brel\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))/i.exec(attrs);
    const relTokens = (relMatch?.[1] ?? relMatch?.[2] ?? relMatch?.[3] ?? "")
      .toLowerCase()
      .split(/\s+/)
      .filter(Boolean);
    if (relTokens.includes("stylesheet") || relTokens.includes("modulepreload")) {
      const hrefMatch = /\bhref\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))/i.exec(attrs);
      const href = hrefMatch?.[1] ?? hrefMatch?.[2] ?? hrefMatch?.[3] ?? "";
      if (!href.startsWith("/") || href.startsWith("//") || !Object.hasOwn(allowedFiles, href)) {
        throw new Error(`HTML audit failed: untrusted link href (${href || "missing"})`);
      }
    }
  }
}

async function fetchStrictBytes(url, headers = {}) {
  const response = await fetch(url, {
    method: "GET",
    headers,
    cache: "no-store",
    redirect: "error",
    signal: AbortSignal.timeout(20_000),
  });
  if (!response.ok) {
    throw new Error(`HTTP ${response.status} fetching ${url}`);
  }
  return {
    bytes: Buffer.from(await response.arrayBuffer()),
    headers: response.headers,
  };
}

async function fetchGithubTrustManifest(commit, options) {
  const repository = options.repository ?? DEFAULT_REPOSITORY;
  if (options.trustManifestFile) {
    const parsed = JSON.parse(readFileSync(options.trustManifestFile, "utf8"));
    return validateManifestShape(parsed, repository, "trust manifest file");
  }

  const githubApiBase = (options.githubApiBase ?? DEFAULT_GITHUB_API_BASE).replace(/\/$/, "");
  const shortSha = commit.slice(0, 12);
  const tag = `build-${shortSha}`;
  const releaseUrl = `${githubApiBase}/repos/${repository}/releases/tags/${tag}`;
  const ghHeaders = {
    Accept: "application/vnd.github+json",
    "User-Agent": "send-v2-verifier",
    ...(process.env.GITHUB_TOKEN ? { Authorization: `Bearer ${process.env.GITHUB_TOKEN}` } : {}),
  };

  let releaseRes;
  try {
    releaseRes = await fetch(releaseUrl, {
      method: "GET",
      headers: ghHeaders,
      cache: "no-store",
      redirect: "follow",
      signal: AbortSignal.timeout(20_000),
    });
  } catch (error) {
    throw new Error(
      `GitHub trust anchor unreachable for ${tag}: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
  if (!releaseRes.ok) {
    throw new Error(
      `GitHub trust anchor release ${tag} not found or inaccessible (HTTP ${releaseRes.status}). Failing closed.`,
    );
  }
  const release = await releaseRes.json();
  if (!release || release.draft === true) {
    throw new Error(`GitHub trust anchor release ${tag} is invalid or draft. Failing closed.`);
  }
  if (release.target_commitish !== commit) {
    throw new Error(
      `GitHub release ${tag} target_commitish mismatch (expected ${commit}, got ${String(release.target_commitish)}). Failing closed.`,
    );
  }
  const asset = Array.isArray(release.assets)
    ? release.assets.find((item) => item && item.name === "build-manifest.json")
    : null;
  if (!asset || typeof asset.browser_download_url !== "string") {
    throw new Error(`GitHub release ${tag} missing build-manifest.json asset. Failing closed.`);
  }
  const assetUrl = new URL(asset.browser_download_url);
  if (!options.allowCustomAssetHosts && !ALLOWED_GITHUB_ASSET_HOSTS.has(assetUrl.hostname)) {
    throw new Error(`Untrusted GitHub asset host: ${assetUrl.hostname}. Failing closed.`);
  }

  const assetRes = await fetch(asset.browser_download_url, {
    method: "GET",
    headers: { "User-Agent": "send-v2-verifier" },
    cache: "no-store",
    redirect: "follow",
    signal: AbortSignal.timeout(20_000),
  });
  if (!assetRes.ok) {
    throw new Error(
      `Failed to fetch GitHub build-manifest.json asset (HTTP ${assetRes.status}). Failing closed.`,
    );
  }
  const finalHost = new URL(assetRes.url).hostname;
  if (!options.allowCustomAssetHosts && !ALLOWED_GITHUB_ASSET_HOSTS.has(finalHost)) {
    throw new Error(`Untrusted redirected GitHub asset host: ${finalHost}. Failing closed.`);
  }
  const parsed = await assetRes.json();
  return validateManifestShape(parsed, repository, "GitHub trust manifest");
}

export async function verifyDeployment(origin, options = {}) {
  const repository = options.repository ?? DEFAULT_REPOSITORY;
  const parsedOrigin = new URL(origin);
  if (parsedOrigin.username || parsedOrigin.password) {
    throw new Error("Origin must not include embedded credentials. Failing closed.");
  }
  if (parsedOrigin.protocol !== "https:" && !isLoopbackOrigin(origin)) {
    throw new Error("Remote origins must use https://. Failing closed.");
  }
  const canonicalOrigin = parsedOrigin.origin;

  // 1. Fetch live /.well-known/build-manifest.json
  const liveManifestFetch = await fetchStrictBytes(
    `${canonicalOrigin}/.well-known/build-manifest.json`,
  );
  let liveManifest;
  try {
    liveManifest = validateManifestShape(
      JSON.parse(liveManifestFetch.bytes.toString("utf8")),
      repository,
      "live manifest",
    );
  } catch (error) {
    throw new Error(
      `Live build manifest invalid: ${error instanceof Error ? error.message : String(error)}`,
    );
  }

  // 2. Fetch independent GitHub Trust Anchor manifest for that exact commit
  const trustManifest = await fetchGithubTrustManifest(liveManifest.commit, options);
  if (trustManifest.commit !== liveManifest.commit) {
    throw new Error(
      `Commit mismatch between live manifest (${liveManifest.commit}) and GitHub trust anchor (${trustManifest.commit}). Failing closed.`,
    );
  }

  const liveKeys = Object.keys(liveManifest.files).sort();
  const trustKeys = Object.keys(trustManifest.files).sort();
  if (
    liveKeys.length !== trustKeys.length ||
    liveKeys.some(
      (key, i) => key !== trustKeys[i] || liveManifest.files[key] !== trustManifest.files[key],
    )
  ) {
    throw new Error(
      "Live build manifest differs from GitHub trust anchor manifest. Failing closed.",
    );
  }

  // 3. Fetch every live asset byte-for-byte and verify SHA-256 + HTML script audit + CSP
  for (const [assetPath, expectedSha256] of Object.entries(trustManifest.files)) {
    const { bytes, headers } = await fetchStrictBytes(`${canonicalOrigin}${assetPath}`);
    const actualSha256 = sha256Hex(bytes);
    if (actualSha256 !== expectedSha256) {
      throw new Error(
        `Asset hash mismatch for ${assetPath}: expected ${expectedSha256}, got ${actualSha256}. Failing closed.`,
      );
    }
    if (assetPath === "/") {
      const csp = headers.get("content-security-policy") ?? "";
      if (
        !csp.includes("script-src 'self'") ||
        csp.includes("unsafe-inline") ||
        !csp.includes("require-trusted-types-for 'script'")
      ) {
        throw new Error(`Strict CSP / Trusted Types check failed on "/". Failing closed.`);
      }
      auditHtmlAssets(bytes.toString("utf8"), trustManifest.files);
    }
  }

  return {
    verified: true,
    origin: canonicalOrigin,
    repository,
    commit: trustManifest.commit,
    checkedFiles: trustKeys.length,
    files: trustManifest.files,
  };
}

export async function ensureDeploymentVerified(origin, options = {}) {
  const allowUnverifiedLocal =
    options.allowUnverifiedLocal === true || process.env.SEND_ALLOW_UNVERIFIED_LOCAL === "1";
  const trustManifestFile = options.trustManifestFile ?? process.env.SEND_TRUST_MANIFEST;
  const githubApiBase = options.githubApiBase ?? process.env.SEND_GITHUB_API_BASE;

  if (allowUnverifiedLocal && isLoopbackOrigin(origin) && !trustManifestFile) {
    return {
      verified: false,
      skippedLocal: true,
      origin: new URL(origin).origin,
    };
  }
  // Never bypass verification for non-loopback origins (e.g., https://send.2-38.com).
  return verifyDeployment(origin, {
    ...options,
    trustManifestFile,
    githubApiBase,
  });
}
