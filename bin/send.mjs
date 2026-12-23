#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { basename } from "node:path";
import {
  DEFAULT_ORIGIN,
  getTransferStatus,
  inspectTransfer,
  PBKDF2_DEFAULT_ITERATIONS,
  parseLink,
  receiveTransfer,
  redactSecrets,
  revokeTransfer,
  uploadTransfer,
} from "./lib/core.mjs";
import { ensureDeploymentVerified, verifyDeployment } from "./lib/verify.mjs";

const TTL_MAP = { "1h": 3600, "24h": 86400, "1d": 86400, "7d": 604800 };

function parseTtlArg(val) {
  if (!val) return 86400;
  if (TTL_MAP[val]) return TTL_MAP[val];
  const num = Number(val);
  if ([3600, 86400, 604800].includes(num)) return num;
  throw new Error("Invalid --ttl (use 1h, 24h, or 7d).");
}

function readAllStdin() {
  return new Promise((resolvePromise, reject) => {
    const chunks = [];
    process.stdin.on("data", (c) => chunks.push(Buffer.from(c)));
    process.stdin.on("end", () => resolvePromise(Buffer.concat(chunks)));
    process.stdin.on("error", reject);
  });
}

const BOOLEAN_FLAGS = new Set([
  "burn",
  "approve",
  "wait",
  "no-wait",
  "json",
  "url-stdin",
  "passphrase-stdin",
  "allow-unverified-local",
  "help",
]);

// Flags that need a value. A missing value must fail closed: silently treating
// `--passphrase` as "no passphrase" or `--out` as "stdout" would weaken a
// transfer or burn a one-time link into the terminal.
const VALUE_FLAGS = new Set([
  "origin",
  "file",
  "name",
  "ttl",
  "passphrase",
  "passphrase-env",
  "passphrase-file",
  "passphrase-iterations",
  "url-file",
  "url-env",
  "out",
  "trust-manifest",
  "github-api-base",
]);

function parseFlags(argv) {
  const flags = {};
  const positional = [];
  let error = null;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--") {
      positional.push(...argv.slice(i + 1));
      break;
    }
    if (arg.startsWith("--")) {
      const eq = arg.indexOf("=");
      const name = eq === -1 ? arg.slice(2) : arg.slice(2, eq);
      const inline = eq === -1 ? undefined : arg.slice(eq + 1);
      const next = argv[i + 1];
      if (BOOLEAN_FLAGS.has(name)) {
        if (inline !== undefined) error ??= `--${name} は値を取りません。`;
        flags[name] = true;
      } else if (VALUE_FLAGS.has(name)) {
        let value = inline;
        if (value === undefined && next !== undefined && !next.startsWith("--")) {
          value = next;
          i++;
        }
        if (value === undefined || value === "") {
          error ??= `--${name} には値を指定してください。`;
        } else {
          flags[name] = value;
        }
      } else {
        // Unknown flags keep their legacy lenient handling.
        const key = arg.slice(2);
        if (next !== undefined && !next.startsWith("--")) {
          flags[key] = next;
          i++;
        } else {
          flags[key] = true;
        }
      }
    } else if (arg === "-h") {
      flags.help = true;
    } else {
      positional.push(arg);
    }
  }
  if (error && !flags.help) throw new Error(error);
  return { flags, positional };
}

async function resolveSecretInput(flags, positionalFirst, kind) {
  if (kind === "url") {
    if (flags["url-stdin"]) {
      const text = (await readAllStdin()).toString("utf8").trim();
      if (!text) throw new Error("Empty URL from stdin.");
      return text;
    }
    if (flags["url-file"]) {
      return readFileSync(String(flags["url-file"]), "utf8").trim();
    }
    if (flags["url-env"]) {
      const val = process.env[String(flags["url-env"])];
      if (!val) throw new Error(`Environment variable ${flags["url-env"]} is not set.`);
      return val.trim();
    }
    if (positionalFirst) return positionalFirst.trim();
    if (process.env.SEND_URL) return process.env.SEND_URL.trim();
    throw new Error(
      "Share URL is required (use --url-stdin, --url-env SEND_URL, or positional arg).",
    );
  }
  if (kind === "passphrase") {
    if (flags["passphrase-stdin"]) {
      return (await readAllStdin()).toString("utf8").replace(/\r?\n$/, "");
    }
    if (flags["passphrase-file"]) {
      return readFileSync(String(flags["passphrase-file"]), "utf8").replace(/\r?\n$/, "");
    }
    if (flags["passphrase-env"]) {
      const val = process.env[String(flags["passphrase-env"])];
      if (val === undefined)
        throw new Error(`Environment variable ${flags["passphrase-env"]} is not set.`);
      return val;
    }
    if (typeof flags.passphrase === "string") return flags.passphrase;
    return undefined;
  }
  return undefined;
}

function sanitizeTerminalText(value) {
  return Array.from(String(value ?? ""), (ch) => {
    const cp = ch.codePointAt(0) ?? 0;
    return cp < 0x20 || (cp >= 0x7f && cp <= 0x9f) ? "?" : ch;
  }).join("");
}

function usage() {
  console.log(`send — ゼロ知識・端末暗号化ファイル/文章転送 CLI (v2)

使い方:
  cat .env | send [--burn] [--ttl 1h|24h|7d] [--approve] [--passphrase-env ENV] [--json]
  send --file <path> [--approve [--no-wait]] [--burn] [--ttl 24h] [--json]
  send inspect [--url-stdin | --url-env SEND_URL | <readUrl>] [--passphrase-env ENV] [--json]
  send get [--url-stdin | --url-env SEND_URL | <readUrl>] [--out <file|dir>] [--passphrase-env ENV] [--json]
  send status <manageUrl> [--json]
  send revoke <manageUrl>
  send verify [--origin https://send.2-38.com] [--trust-manifest <file>] [--json]

セキュリティ推奨:
  - シェル履歴や ps への鍵漏洩を防ぐため、--url-stdin / --url-env / --passphrase-env の利用を推奨します。
  - 本番オリジン (https://send.2-38.com) に対しては、毎回 GitHub 公式ビルドマニフェストとの一致を検証します (Fail-Closed)。`);
}

async function main() {
  const argv = process.argv.slice(2);
  const subcommands = new Set(["put", "inspect", "get", "status", "revoke", "verify"]);
  const cmd = subcommands.has(argv[0]) ? argv[0] : "put";
  const rest = subcommands.has(argv[0]) ? argv.slice(1) : argv;
  const { flags, positional } = parseFlags(rest);

  if (flags.help) {
    usage();
    return;
  }

  const verifyOpts = {
    allowUnverifiedLocal: flags["allow-unverified-local"] === true,
    trustManifestFile:
      typeof flags["trust-manifest"] === "string" ? flags["trust-manifest"] : undefined,
    githubApiBase:
      typeof flags["github-api-base"] === "string" ? flags["github-api-base"] : undefined,
  };

  if (cmd === "verify") {
    const origin = String(flags.origin ?? process.env.SEND_ORIGIN ?? DEFAULT_ORIGIN);
    const result = await verifyDeployment(origin, verifyOpts);
    if (flags.json) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      console.log(
        `verified: true\norigin: ${result.origin}\ncommit: ${result.commit}\nfiles: ${result.checkedFiles}`,
      );
    }
    return;
  }

  if (cmd === "inspect") {
    const readUrl = await resolveSecretInput(flags, positional[0], "url");
    const passphrase = await resolveSecretInput(flags, undefined, "passphrase");
    const parsed = parseLink(readUrl, "r");
    await ensureDeploymentVerified(parsed.origin, verifyOpts);
    const info = await inspectTransfer(readUrl, { passphrase });
    const summary = {
      transferId: info.transferId,
      version: info.version,
      burnAfterRead: info.burnAfterRead,
      hasPassphrase: info.hasPassphrase,
      expiresAt: info.expiresAt,
      manifestDecrypted: info.manifestDecrypted,
      kind: info.manifest?.kind ?? null,
      name: info.manifest?.name ?? null,
      safeName: info.safeName,
      size: info.manifest?.size ?? null,
      mime: info.manifest?.mime ?? null,
      passkeySignature: info.passkeySignature,
    };
    if (flags.json) {
      console.log(JSON.stringify(summary, null, 2));
    } else {
      console.log(`Transfer ID: ${summary.transferId}`);
      if (summary.manifestDecrypted) {
        console.log(
          `Name: ${sanitizeTerminalText(summary.name)} (safe: ${sanitizeTerminalText(summary.safeName)})`,
        );
        console.log(`Kind: ${sanitizeTerminalText(summary.kind)} | Size: ${summary.size} bytes`);
      } else {
        console.log("Manifest: encrypted (passphrase required)");
      }
      console.log(
        `Burn after read: ${summary.burnAfterRead} | Passphrase: ${summary.hasPassphrase}`,
      );
      console.log(
        `Passkey signature: ${
          summary.passkeySignature.signed
            ? summary.passkeySignature.verified
              ? `VERIFIED (${sanitizeTerminalText(summary.passkeySignature.label)} / ${sanitizeTerminalText(summary.passkeySignature.keyFingerprint)})`
              : `INVALID (${sanitizeTerminalText(summary.passkeySignature.reason)})`
            : "unsigned (anonymous)"
        }`,
      );
    }
    return;
  }

  if (cmd === "get") {
    const readUrl = await resolveSecretInput(flags, positional[0], "url");
    const passphrase = await resolveSecretInput(flags, undefined, "passphrase");
    const parsed = parseLink(readUrl, "r");
    await ensureDeploymentVerified(parsed.origin, verifyOpts);
    const outArg = typeof flags.out === "string" ? flags.out : undefined;
    const result = await receiveTransfer(readUrl, {
      passphrase,
      outputFile: outArg,
    });
    if (flags.json) {
      console.log(
        JSON.stringify(
          {
            transferId: result.transferId,
            kind: result.manifest.kind,
            name: result.manifest.name,
            safeName: result.safeName,
            size: result.manifest.size,
            sha256: result.sha256,
            savedPath: result.savedPath,
            burnAfterRead: result.burnAfterRead,
            passkeySignature: result.passkeySignature,
            ...(result.savedPath === null && result.manifest.kind === "text"
              ? { text: result.plaintext.toString("utf8") }
              : {}),
          },
          null,
          2,
        ),
      );
    } else if (result.savedPath) {
      console.log(
        `Saved: ${result.savedPath} (${result.manifest.size} bytes, sha256=${result.sha256})`,
      );
    } else {
      process.stdout.write(result.plaintext);
    }
    return;
  }

  if (cmd === "status") {
    const manageUrl = await resolveSecretInput(flags, positional[0], "url");
    const parsed = parseLink(manageUrl, "m");
    await ensureDeploymentVerified(parsed.origin, verifyOpts);
    const status = await getTransferStatus(manageUrl);
    console.log(JSON.stringify(status, null, 2));
    return;
  }

  if (cmd === "revoke") {
    const manageUrl = await resolveSecretInput(flags, positional[0], "url");
    const parsed = parseLink(manageUrl, "m");
    await ensureDeploymentVerified(parsed.origin, verifyOpts);
    await revokeTransfer(manageUrl);
    console.log(JSON.stringify({ id: parsed.id, state: "revoked" }));
    return;
  }

  // Default: put (send file or stdin text)
  const origin = String(flags.origin ?? process.env.SEND_ORIGIN ?? DEFAULT_ORIGIN);
  await ensureDeploymentVerified(origin, verifyOpts);

  const ttlSeconds = parseTtlArg(flags.ttl);
  const burnAfterRead = flags.burn === true;
  const requireApproval = flags.approve === true;
  const passphrase = await resolveSecretInput(flags, undefined, "passphrase");
  const passphraseIterations = flags["passphrase-iterations"]
    ? Number(flags["passphrase-iterations"])
    : PBKDF2_DEFAULT_ITERATIONS;

  let bytes;
  let kind;
  let name;
  let mime;
  if (typeof flags.file === "string") {
    bytes = readFileSync(flags.file);
    kind = "file";
    name = typeof flags.name === "string" ? flags.name : basename(flags.file);
    mime = "application/octet-stream";
  } else {
    bytes = await readAllStdin();
    if (bytes.byteLength === 0) {
      throw new Error("No input provided (pass --file <path> or pipe content to stdin).");
    }
    kind = "text";
    name = typeof flags.name === "string" ? flags.name : "文章.txt";
    mime = "text/plain;charset=utf-8";
  }

  const uploaded = await uploadTransfer({
    origin,
    bytes,
    kind,
    name,
    mime,
    ttlSeconds,
    burnAfterRead,
    passphrase,
    passphraseIterations,
    requireApproval,
  });

  if (requireApproval && !flags["no-wait"]) {
    if (flags.json) {
      console.error(
        JSON.stringify({
          event: "pending_approval",
          id: uploaded.id,
          approvalUrl: uploaded.approvalUrl,
          manifestSha256: uploaded.manifestSha256,
          approvalExpiresAt: uploaded.approvalExpiresAt,
        }),
      );
    } else {
      console.error(
        `Approval required! Open in browser and sign with passkey:\n${uploaded.approvalUrl}`,
      );
      console.error(`manifestSha256: ${uploaded.manifestSha256}`);
      console.error("Waiting for passkey approval...");
    }
    const deadline = uploaded.approvalExpiresAt ?? Date.now() + 1_200_000;
    while (Date.now() < deadline) {
      const status = await getTransferStatus(uploaded.manageUrl);
      if (status.state === "ready") {
        const out = {
          id: uploaded.id,
          state: "ready",
          readUrl: uploaded.readUrl,
          manageUrl: uploaded.manageUrl,
          expiresAt: uploaded.expiresAt,
          burnAfterRead: uploaded.burnAfterRead,
          hasPassphrase: uploaded.hasPassphrase,
          signature: status.signatureSummary ?? null,
        };
        if (flags.json) {
          console.log(JSON.stringify(out, null, 2));
        } else {
          console.log(`Approved! Share link:\n${out.readUrl}\nManage link:\n${out.manageUrl}`);
        }
        return;
      }
      if (status.state === "revoked") {
        throw new Error("Transfer approval was rejected or revoked.");
      }
      await new Promise((r) => setTimeout(r, 1500));
    }
    throw new Error("Approval timed out.");
  }

  const out = {
    id: uploaded.id,
    state: uploaded.state,
    ...(uploaded.approvalUrl ? { approvalUrl: uploaded.approvalUrl } : {}),
    readUrl: uploaded.readUrl,
    manageUrl: uploaded.manageUrl,
    expiresAt: uploaded.expiresAt,
    approvalExpiresAt: uploaded.approvalExpiresAt,
    manifestSha256: uploaded.manifestSha256,
    chunksRootSha256: uploaded.chunksRootSha256,
    burnAfterRead: uploaded.burnAfterRead,
    hasPassphrase: uploaded.hasPassphrase,
  };
  if (flags.json) {
    console.log(JSON.stringify(out, null, 2));
  } else if (uploaded.approvalUrl) {
    console.log(`Approval URL (open in browser to sign with passkey):\n${uploaded.approvalUrl}`);
    console.log(`Manage URL:\n${uploaded.manageUrl}`);
    console.log(`manifestSha256: ${uploaded.manifestSha256}`);
  } else {
    console.log(`Share URL:\n${uploaded.readUrl}\nManage URL:\n${uploaded.manageUrl}`);
  }
}

main().catch((error) => {
  const message = redactSecrets(error instanceof Error ? error.message : String(error));
  console.error(`send error: ${message}`);
  process.exit(1);
});
