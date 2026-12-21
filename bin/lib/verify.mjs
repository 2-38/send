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

const NAMED_HTML_ENTITIES = new Map([
  ["amp", "&"],
  ["lt", "<"],
  ["gt", ">"],
  ["quot", '"'],
  ["apos", "'"],
  ["colon", ":"],
  ["tab", "\t"],
  ["newline", "\n"],
  ["sol", "/"],
  ["bsol", "\\"],
  ["nbsp", "\u00a0"],
  ["semi", ";"],
]);

const RAW_TEXT_TAGS = new Set(["script", "style", "textarea", "title", "xmp"]);

const URI_ATTR_NAMES = new Set([
  "href",
  "src",
  "action",
  "formaction",
  "xlink:href",
  "data",
  "poster",
  "cite",
  "background",
  "longdesc",
  "ping",
  "usemap",
]);

function isAsciiWhitespace(ch) {
  return ch === " " || ch === "\t" || ch === "\n" || ch === "\r" || ch === "\f";
}

function decodeHtmlEntities(input) {
  if (!input.includes("&")) return input;
  return input.replace(
    /&(?:#x([0-9a-fA-F]+);?|#([0-9]+);?|([a-zA-Z]+);)/g,
    (match, hex, dec, named) => {
      if (hex !== undefined || dec !== undefined) {
        const cp = Number.parseInt(hex ?? dec, hex !== undefined ? 16 : 10);
        if (!Number.isFinite(cp) || cp <= 0 || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) {
          return "\uFFFD";
        }
        return String.fromCodePoint(cp);
      }
      if (named !== undefined) {
        return NAMED_HTML_ENTITIES.get(named.toLowerCase()) ?? match;
      }
      return match;
    },
  );
}

function isJavaScriptUri(value) {
  let normalized = "";
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code === 0x09 || code === 0x0a || code === 0x0d) continue;
    if (normalized.length === 0 && code <= 0x20) continue;
    normalized += value[i];
  }
  return normalized.slice(0, 11).toLowerCase() === "javascript:";
}

function scanHtmlElements(html) {
  const elements = [];
  const len = html.length;
  const lowerHtml = html.toLowerCase();
  let i = 0;

  while (i < len) {
    const lt = html.indexOf("<", i);
    if (lt === -1) break;
    i = lt;

    if (html.startsWith("<!--", i)) {
      if (html.startsWith("<!-->", i)) {
        i += 5;
        continue;
      }
      if (html.startsWith("<!--->", i)) {
        i += 6;
        continue;
      }
      const endStd = html.indexOf("-->", i + 4);
      const endBang = html.indexOf("--!>", i + 4);
      if (endStd === -1 && endBang === -1) break;
      if (endStd !== -1 && (endBang === -1 || endStd < endBang)) {
        i = endStd + 3;
      } else {
        i = endBang + 4;
      }
      continue;
    }

    const next = html[i + 1] ?? "";
    if (next === "!" || next === "?" || next === "/") {
      const gt = html.indexOf(">", i + 2);
      if (gt === -1) break;
      i = gt + 1;
      continue;
    }

    if (!((next >= "a" && next <= "z") || (next >= "A" && next <= "Z"))) {
      i += 1;
      continue;
    }

    let nameEnd = i + 2;
    while (nameEnd < len) {
      const ch = html[nameEnd];
      if (isAsciiWhitespace(ch) || ch === "/" || ch === ">") break;
      nameEnd++;
    }
    const tagName = lowerHtml.slice(i + 1, nameEnd);
    i = nameEnd;

    const attrs = [];
    let closedTag = false;
    while (i < len) {
      while (i < len && (isAsciiWhitespace(html[i]) || html[i] === "/")) {
        i++;
      }
      if (i >= len) break;
      if (html[i] === ">") {
        closedTag = true;
        i++;
        break;
      }

      const attrStart = i;
      while (i < len) {
        const ch = html[i];
        if (isAsciiWhitespace(ch) || ch === "/" || ch === "=" || ch === ">") break;
        i++;
      }
      const attrName = lowerHtml.slice(attrStart, i);
      while (i < len && isAsciiWhitespace(html[i])) i++;

      let rawValue = "";
      if (i < len && html[i] === "=") {
        i++;
        while (i < len && isAsciiWhitespace(html[i])) i++;
        if (i < len && (html[i] === '"' || html[i] === "'")) {
          const quote = html[i++];
          const valStart = i;
          const quoteEnd = html.indexOf(quote, valStart);
          if (quoteEnd === -1) {
            rawValue = html.slice(valStart);
            i = len;
          } else {
            rawValue = html.slice(valStart, quoteEnd);
            i = quoteEnd + 1;
          }
        } else {
          const valStart = i;
          while (i < len && !isAsciiWhitespace(html[i]) && html[i] !== ">") {
            i++;
          }
          rawValue = html.slice(valStart, i);
        }
      }
      if (attrName) {
        attrs.push({ name: attrName, value: decodeHtmlEntities(rawValue) });
      }
    }

    let rawText = "";
    let unclosed = !closedTag;
    if (closedTag && RAW_TEXT_TAGS.has(tagName)) {
      const bodyStart = i;
      const closeNeedle = `</${tagName}`;
      let searchFrom = bodyStart;
      let closeIdx = -1;
      let closeTagEnd = -1;
      while (searchFrom < len) {
        const found = lowerHtml.indexOf(closeNeedle, searchFrom);
        if (found === -1) break;
        const afterName = found + closeNeedle.length;
        const boundary = html[afterName] ?? "";
        if (
          afterName === len ||
          isAsciiWhitespace(boundary) ||
          boundary === "/" ||
          boundary === ">"
        ) {
          closeIdx = found;
          const gt = html.indexOf(">", afterName);
          closeTagEnd = gt === -1 ? len : gt + 1;
          break;
        }
        searchFrom = afterName;
      }
      if (closeIdx === -1) {
        rawText = html.slice(bodyStart);
        unclosed = true;
        i = len;
      } else {
        rawText = html.slice(bodyStart, closeIdx);
        i = closeTagEnd;
      }
    }

    elements.push({ tagName, attrs, rawText, unclosed });
  }

  return elements;
}

function auditHtmlAssets(htmlText, allowedFiles) {
  // Parse actual HTML elements and decoded attribute values (ignoring comments and body text)
  // to reject dangerous constructs, inline <script> bodies, or unverified script/link assets.
  const elements = scanHtmlElements(htmlText);
  let scriptCount = 0;

  for (const el of elements) {
    if (el.tagName === "iframe") {
      throw new Error("HTML audit failed: unexpected <iframe> detected");
    }
    if (el.tagName === "base") {
      throw new Error("HTML audit failed: unexpected <base> detected");
    }

    for (const attr of el.attrs) {
      if (/^on[a-z]+$/i.test(attr.name)) {
        throw new Error(`HTML audit failed: inline event handler detected (${attr.name})`);
      }
      if (URI_ATTR_NAMES.has(attr.name) && isJavaScriptUri(attr.value)) {
        throw new Error(`HTML audit failed: javascript: URI detected in ${attr.name}`);
      }
    }

    if (el.tagName === "meta") {
      const isRefresh = el.attrs.some(
        (attr) => attr.name === "http-equiv" && attr.value.trim().toLowerCase() === "refresh",
      );
      if (isRefresh) {
        for (const attr of el.attrs) {
          if (attr.name !== "content") continue;
          const urlMatch = /;\s*url\s*=\s*(?:"([^"]*)"|'([^']*)'|(.*))/i.exec(attr.value);
          const refreshTarget = urlMatch?.[1] ?? urlMatch?.[2] ?? urlMatch?.[3] ?? "";
          if (refreshTarget && isJavaScriptUri(refreshTarget)) {
            throw new Error("HTML audit failed: javascript: URI detected in meta refresh");
          }
        }
      }
    }

    if (el.tagName === "script") {
      scriptCount++;
      if (el.unclosed) {
        throw new Error("HTML audit failed: unclosed <script> tag detected");
      }
      if (el.rawText.trim().length > 0) {
        throw new Error("HTML audit failed: unexpected inline <script> detected");
      }
      const srcAttrs = el.attrs.filter((attr) => attr.name === "src");
      if (srcAttrs.length === 0) {
        throw new Error("HTML audit failed: untrusted script src (missing)");
      }
      for (const attr of srcAttrs) {
        const src = attr.value;
        if (!src.startsWith("/") || src.startsWith("//") || !Object.hasOwn(allowedFiles, src)) {
          throw new Error(`HTML audit failed: untrusted script src (${src || "missing"})`);
        }
      }
    }

    if (el.tagName === "link") {
      const relTokens = el.attrs
        .filter((attr) => attr.name === "rel")
        .flatMap((attr) =>
          attr.value
            .toLowerCase()
            .split(/[\t\n\f\r ]+/)
            .filter(Boolean),
        );
      if (relTokens.includes("stylesheet") || relTokens.includes("modulepreload")) {
        const hrefAttrs = el.attrs.filter((attr) => attr.name === "href");
        if (hrefAttrs.length === 0) {
          throw new Error("HTML audit failed: untrusted link href (missing)");
        }
        for (const attr of hrefAttrs) {
          const href = attr.value;
          if (
            !href.startsWith("/") ||
            href.startsWith("//") ||
            !Object.hasOwn(allowedFiles, href)
          ) {
            throw new Error(`HTML audit failed: untrusted link href (${href || "missing"})`);
          }
        }
      }
    }
  }

  if (scriptCount === 0) {
    throw new Error("HTML audit failed: expected application <script> tag not found");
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
