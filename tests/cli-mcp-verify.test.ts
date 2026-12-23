import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { verifyDeployment } from "../bin/lib/verify.mjs";
import { encodeBase64Url } from "../src/client/crypto";
import { rawToDerP256 } from "../src/shared/webauthn";
import { startWorker } from "./worker/harness";

function sha256Hex(buf: Buffer | string): string {
  return createHash("sha256").update(buf).digest("hex");
}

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

async function startFixtureServer(
  handler: (req: http.IncomingMessage, res: http.ServerResponse) => void | Promise<void>,
): Promise<{ server: http.Server; origin: string }> {
  const server = http.createServer((req, res) => {
    Promise.resolve(handler(req, res)).catch((err) => {
      res.statusCode = 500;
      res.end(String(err));
    });
  });
  await new Promise<void>((yes) => server.listen(0, "127.0.0.1", yes));
  const addr = server.address();
  if (!addr || typeof addr === "string") throw new Error("no addr");
  return { server, origin: `http://127.0.0.1:${addr.port}` };
}

function runCli(
  args: string[],
  opts: { stdin?: string; env?: Record<string, string> } = {},
): Promise<{ code: number; stdout: string; stderr: string }> {
  return new Promise((resolvePromise) => {
    const child = spawn(process.execPath, [resolve("bin/send.mjs"), ...args], {
      env: { ...process.env, ...opts.env },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => {
      stdout += d.toString("utf8");
    });
    child.stderr.on("data", (d) => {
      stderr += d.toString("utf8");
    });
    child.on("close", (code) => resolvePromise({ code: code ?? 1, stdout, stderr }));
    if (opts.stdin !== undefined) {
      child.stdin.write(opts.stdin);
    }
    child.stdin.end();
  });
}

async function callMcpStdio(
  messages: unknown[],
  env: Record<string, string> = {},
): Promise<Array<Record<string, unknown>>> {
  return new Promise((resolvePromise, reject) => {
    const child = spawn(process.execPath, [resolve("bin/send-mcp.mjs")], {
      env: { ...process.env, ...env },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let buf = "";
    let stderr = "";
    const responses: Array<Record<string, unknown>> = [];
    const expectedCount = messages.filter(
      (m) => typeof (m as { id?: unknown }).id !== "undefined",
    ).length;

    child.stdout.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      const lines = buf.split("\n");
      buf = lines.pop() ?? "";
      for (const line of lines) {
        if (!line.trim()) continue;
        responses.push(JSON.parse(line) as Record<string, unknown>);
        if (responses.length >= expectedCount) {
          child.stdin.end();
        }
      }
    });
    child.stderr.on("data", (d) => {
      stderr += d.toString("utf8");
    });
    child.on("close", (code) => {
      if (responses.length < expectedCount) {
        reject(new Error(`MCP exited (${code}) before responses. stderr: ${stderr}`));
      } else {
        resolvePromise(responses);
      }
    });
    for (const msg of messages) {
      child.stdin.write(`${JSON.stringify(msg)}\n`);
    }
  });
}

describe("fail-closed deployment verification against GitHub trust anchor", () => {
  const servers: http.Server[] = [];
  afterEach(async () => {
    for (const s of servers.splice(0)) {
      await new Promise<void>((yes) => s.close(() => yes()));
    }
  });

  it("verifies live assets byte-for-byte against GitHub release manifest and fails closed on 1-byte tamper or script injection", async () => {
    const commit = "a".repeat(40);
    const jsBytes = Buffer.from("console.log('clean');\n", "utf8");
    const cssBytes = Buffer.from("body{color:#111}\n", "utf8");
    const skillBytes = Buffer.from("# send skill\n", "utf8");
    const indexHtml = Buffer.from(
      `<!doctype html><html><head><link rel="stylesheet" href="/assets/app.css"><script type="module" src="/assets/app.js"></script></head><body>ok</body></html>`,
      "utf8",
    );
    const officialManifest = {
      schema: 1,
      repository: "kandotrun/send",
      commit,
      builtAt: "2026-12-20T00:00:00.000Z",
      files: {
        "/": sha256Hex(indexHtml),
        "/assets/app.css": sha256Hex(cssBytes),
        "/assets/app.js": sha256Hex(jsBytes),
        "/SKILL.md": sha256Hex(skillBytes),
      },
    };

    let tamperJs = false;
    let injectScript = false;
    let dropGithubRelease = false;

    const gh = await startFixtureServer((req, res) => {
      if (dropGithubRelease) {
        res.statusCode = 404;
        res.end(JSON.stringify({ message: "Not Found" }));
        return;
      }
      if (req.url === `/repos/kandotrun/send/releases/tags/build-${commit.slice(0, 12)}`) {
        res.setHeader("Content-Type", "application/json");
        res.end(
          JSON.stringify({
            tag_name: `build-${commit.slice(0, 12)}`,
            draft: false,
            target_commitish: commit,
            assets: [
              {
                name: "build-manifest.json",
                browser_download_url: `${gh.origin}/download/build-manifest.json`,
              },
            ],
          }),
        );
        return;
      }
      if (req.url === "/download/build-manifest.json") {
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify(officialManifest));
        return;
      }
      res.statusCode = 404;
      res.end("not found");
    });
    servers.push(gh.server);

    const site = await startFixtureServer((req, res) => {
      res.setHeader(
        "Content-Security-Policy",
        "default-src 'none'; script-src 'self'; style-src 'self'; require-trusted-types-for 'script'",
      );
      if (req.url === "/.well-known/build-manifest.json") {
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify(officialManifest));
        return;
      }
      if (req.url === "/") {
        res.setHeader("Content-Type", "text/html");
        res.end(
          injectScript
            ? Buffer.from(`${indexHtml.toString("utf8")}<script>alert(1)</script>`)
            : indexHtml,
        );
        return;
      }
      if (req.url === "/assets/app.js") {
        res.setHeader("Content-Type", "text/javascript");
        res.end(tamperJs ? Buffer.from("console.log('clean');!\n") : jsBytes);
        return;
      }
      if (req.url === "/assets/app.css") {
        res.setHeader("Content-Type", "text/css");
        res.end(cssBytes);
        return;
      }
      if (req.url === "/SKILL.md") {
        res.setHeader("Content-Type", "text/markdown");
        res.end(skillBytes);
        return;
      }
      res.statusCode = 404;
      res.end("not found");
    });
    servers.push(site.server);

    // 1. Clean deployment passes byte-for-byte
    const ok = await verifyDeployment(site.origin, {
      githubApiBase: gh.origin,
      allowCustomAssetHosts: true,
    });
    expect(ok.verified).toBe(true);
    expect(ok.commit).toBe(commit);
    expect(ok.checkedFiles).toBe(4);

    // 2. 1-byte tamper in JS -> fails closed
    tamperJs = true;
    await expect(
      verifyDeployment(site.origin, { githubApiBase: gh.origin, allowCustomAssetHosts: true }),
    ).rejects.toThrow(/\/assets\/app\.js|mismatch/i);
    tamperJs = false;

    // 3. Injected inline script in HTML -> fails closed
    injectScript = true;
    await expect(
      verifyDeployment(site.origin, { githubApiBase: gh.origin, allowCustomAssetHosts: true }),
    ).rejects.toThrow(/mismatch|script/i);
    injectScript = false;

    // 4. Missing GitHub release trust anchor -> fails closed
    dropGithubRelease = true;
    await expect(
      verifyDeployment(site.origin, { githubApiBase: gh.origin, allowCustomAssetHosts: true }),
    ).rejects.toThrow(/GitHub|release|trust/i);
  });

  it("rejects non-loopback plaintext HTTP origins, credentialed origins, and unsafe HTML constructs", async () => {
    await expect(verifyDeployment("http://send.2-38.com")).rejects.toThrow(/https/i);
    await expect(verifyDeployment("https://user:pass@send.2-38.com")).rejects.toThrow(
      /credentials/i,
    );

    const commit = "b".repeat(40);
    const jsBytes = Buffer.from("console.log('clean');\n", "utf8");
    const cssBytes = Buffer.from("body{color:#111}\n", "utf8");
    const skillBytes = Buffer.from("# send skill\n", "utf8");

    const badHtmlCases = [
      {
        label: "multi-token alternate stylesheet",
        html: `<!doctype html><html><head><link rel="alternate stylesheet" href="https://evil.example/x.css"><script type="module" src="/assets/app.js"></script></head><body>ok</body></html>`,
        expected: /untrusted link href/i,
      },
      {
        label: "data-rel before real stylesheet rel",
        html: `<!doctype html><html><head><link data-rel="icon" rel="stylesheet" href="https://evil.example/x.css"><script type="module" src="/assets/app.js"></script></head><body>ok</body></html>`,
        expected: /untrusted link href/i,
      },
      {
        label: "entity-encoded stylesheet rel",
        html: `<!doctype html><html><head><link rel="style&#115;heet" href="https://evil.example/x.css"><script type="module" src="/assets/app.js"></script></head><body>ok</body></html>`,
        expected: /untrusted link href/i,
      },
      {
        label: "inline event handler",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/assets/app.css"><script type="module" src="/assets/app.js"></script></head><body onload="alert(1)">ok</body></html>`,
        expected: /inline event handler/i,
      },
      {
        label: "slash-delimited inline event handler",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/assets/app.css"><script type="module" src="/assets/app.js"></script></head><body><svg/onload=alert(1)></body></html>`,
        expected: /inline event handler/i,
      },
      {
        label: "quote-adjacent inline event handler",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/assets/app.css"><script type="module" src="/assets/app.js"></script></head><body><img src="/assets/app.css"onerror=alert(1)></body></html>`,
        expected: /inline event handler/i,
      },
      {
        label: "standalone equals sign before inline event handler",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/assets/app.css"><script type="module" src="/assets/app.js"></script></head><body><img = onerror="alert(1)" src="/assets/app.css"></body></html>`,
        expected: /malformed attribute|inline event handler/i,
      },
      {
        label: "iframe injection",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/assets/app.css"><script type="module" src="/assets/app.js"></script></head><body><iframe src="https://evil.example"></iframe></body></html>`,
        expected: /iframe/i,
      },
      {
        label: "javascript URI",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/assets/app.css"><script type="module" src="/assets/app.js"></script></head><body><a href="javascript:alert(1)">x</a></body></html>`,
        expected: /javascript:/i,
      },
      {
        label: "entity-encoded javascript URI",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/assets/app.css"><script type="module" src="/assets/app.js"></script></head><body><a href="java&#x73;cript&colon;alert(1)">x</a></body></html>`,
        expected: /javascript:/i,
      },
      {
        label: "commented-out only script tag",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/assets/app.css"><!-- <script type="module" src="/assets/app.js"></script> --></head><body>ok</body></html>`,
        expected: /script.*not found/i,
      },
      {
        label: "iframe after Unicode U+0130 character",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/assets/app.css"><script type="module" src="/assets/app.js"></script></head><body><p>İ</p><iframe src="https://evil.example"></iframe></body></html>`,
        expected: /iframe/i,
      },
      {
        label: "iframe inside SVG title HTML integration point",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/assets/app.css"><script type="module" src="/assets/app.js"></script></head><body><svg><title><iframe src="https://evil.example"></iframe></title></svg></body></html>`,
        expected: /iframe/i,
      },
      {
        label: "script inside foreign SVG element",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/assets/app.css"><script type="module" src="/assets/app.js"></script></head><body><svg><script href="https://evil.example/x.js"/></svg></body></html>`,
        expected: /foreign content/i,
      },
      {
        label: "unknown uppercase named entity in script src must not normalize",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/assets/app.css"><script type="module" src="/assets&SOL;app.js"></script></head><body>ok</body></html>`,
        expected: /untrusted script src/i,
      },
      {
        label: "unterminated comment sequence inside textarea must not hide following script",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/assets/app.css"><script type="module" src="/assets/app.js"></script></head><body><textarea><!--</textarea><script src="/unverified.js"></script></body></html>`,
        expected: /untrusted script src/i,
      },
      {
        label:
          "unterminated comment sequence inside SVG title textarea must not hide following script",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/assets/app.css"><script type="module" src="/assets/app.js"></script></head><body><svg><title><textarea><!--</textarea><script src="/unverified.js"></script></title></svg></body></html>`,
        expected: /untrusted script src/i,
      },
      {
        label: "quoted attribute inside end tag must not hide following script via bogus textarea",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/assets/app.css"><script type="module" src="/assets/app.js"></script></head><body></div x="><textarea>"><script src="/unverified.js"></script></body></html>`,
        expected: /malformed end tag/i,
      },
      {
        label: "quoted attribute inside textarea closing tag must fail closed",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/assets/app.css"><script type="module" src="/assets/app.js"></script></head><body><textarea></textarea a="><!--"><script src="/unverified.js"></script></body></html>`,
        expected: /malformed closing tag/i,
      },
      {
        label:
          "noscript raw text in scripting-enabled browser must not let inner textarea hide following script",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/assets/app.css"><script type="module" src="/assets/app.js"></script></head><body><noscript><textarea></noscript><script src="/unverified.js"></script></body></html>`,
        expected: /untrusted script src/i,
      },
      {
        label:
          "unsafe elements inside noscript must also be rejected for scripting-disabled browsers",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/assets/app.css"><script type="module" src="/assets/app.js"></script></head><body><noscript><iframe src="https://evil.example"></iframe></noscript></body></html>`,
        expected: /iframe/i,
      },
      {
        label: "unverified stylesheet inside noscript must be rejected",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/assets/app.css"><script type="module" src="/assets/app.js"></script></head><body><noscript><link rel="stylesheet" href="https://evil.example/x.css"></noscript></body></html>`,
        expected: /untrusted link href/i,
      },
      {
        label: "slash followed by whitespace on svg start tag is not self-closing",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/assets/app.css"><script type="module" src="/assets/app.js"></script></head><body><svg/ ><title><iframe src="https://evil.example"></iframe></title></svg></body></html>`,
        expected: /iframe/i,
      },
      {
        label: "MathML integration tag mi inside SVG must not switch to HTML namespace",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/assets/app.css"><script type="module" src="/assets/app.js"></script></head><body><svg><mi><title><iframe src="https://evil.example"></iframe></title></mi></svg></body></html>`,
        expected: /iframe/i,
      },
      {
        label: "MathML annotation-xml with duplicate encoding must follow first attribute",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/assets/app.css"><script type="module" src="/assets/app.js"></script></head><body><math><annotation-xml encoding="image/svg+xml" encoding="text/html"><title><p><iframe src="https://evil.example"></iframe></p></title></annotation-xml></math></body></html>`,
        expected: /iframe/i,
      },
      {
        label: "mismatched </svg> inside HTML element under foreignObject must not pop outer svg",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/assets/app.css"><script type="module" src="/assets/app.js"></script></head><body><svg><foreignObject><div></svg></div></foreignObject><title><iframe src="https://evil.example"></iframe></title></svg></body></html>`,
        expected: /iframe/i,
      },
      {
        label: "ordinary SVG ancestor g closing an open SVG title must restore SVG context",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/assets/app.css"><script type="module" src="/assets/app.js"></script></head><body><svg><g><title></g><title><script src="https://evil.example/x.js"></script></title></svg></body></html>`,
        expected: /untrusted script src/i,
      },
      {
        label:
          "implied HTML p closure inside SVG foreignObject must not hide following SVG title iframe",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/assets/app.css"><script type="module" src="/assets/app.js"></script></head><body><svg><foreignObject><p><div></div></foreignObject><title><iframe src="https://evil.example"></iframe></title></svg></body></html>`,
        expected: /iframe/i,
      },
      {
        label:
          "unsupported foreign integration points and MathML fail closed even without obvious inner tags",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/assets/app.css"><script type="module" src="/assets/app.js"></script></head><body><svg><foreignObject><p>hi</p></foreignObject></svg></body></html>`,
        expected: /unsupported SVG HTML integration point/i,
      },
      {
        label: "MathML foreign content fails closed",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/assets/app.css"><script type="module" src="/assets/app.js"></script></head><body><math><mi>x</mi></math></body></html>`,
        expected: /unsupported foreign element <math>/i,
      },
      {
        label: "unclosed SVG element fails closed",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/assets/app.css"><script type="module" src="/assets/app.js"></script></head><body><svg><path d="M0 0" /></body></html>`,
        expected: /unmatched closing tag|unclosed foreign element/i,
      },
      {
        label: "frameset insertion mode ignoring title must fail closed",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/assets/app.css"><script type="module" src="/assets/app.js"></script></head><frameset><title><frame src="https://evil.example" onload="alert(1)"></title></frameset></html>`,
        expected: /unsupported <frameset>/i,
      },
      {
        label: "select insertion mode ignoring title must fail closed",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/assets/app.css"><script type="module" src="/assets/app.js"></script></head><body><select><title><script src="/unverified.js"></script></title></select></body></html>`,
        expected: /unsupported <title> inside <select>/i,
      },
      {
        label: "self-closing slash on select still enters select insertion mode and fails closed",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/assets/app.css"><script type="module" src="/assets/app.js"></script></head><body><select/><title><script src="/unverified.js"></script></title></select></body></html>`,
        expected: /unsupported <title> inside <select>/i,
      },
      {
        label: "SVG SMIL set/animate javascript URI must fail closed",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/assets/app.css"><script type="module" src="/assets/app.js"></script></head><body><svg><a id="x"><text>click</text></a><set href="#x" attributeName="href" to="javascript:alert(1)"/></svg></body></html>`,
        expected: /javascript:|unsupported SVG/i,
      },
      {
        label: "SVG animate values list with javascript URI must fail closed",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/assets/app.css"><script type="module" src="/assets/app.js"></script></head><body><svg><animate attributeName="href" values="#ok;javascript:alert(1)"/></svg></body></html>`,
        expected: /javascript:|unsupported SVG/i,
      },
      {
        label:
          "meta refresh with leading whitespace before delay and javascript URI must fail closed",
        html: `<!doctype html><html><head><meta http-equiv="refresh" content=" 0;url=javascript:alert(1)"><link rel="stylesheet" href="/assets/app.css"><script type="module" src="/assets/app.js"></script></head><body>ok</body></html>`,
        expected: /javascript: URI detected in meta refresh/i,
      },
      {
        label: "uppercase hex entity in javascript URI must be decoded and rejected",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/assets/app.css"><script type="module" src="/assets/app.js"></script></head><body><a href="java&#X73;cript:alert(1)">x</a></body></html>`,
        expected: /javascript:/i,
      },
      {
        label: "unterminated HTML comment must fail closed",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/assets/app.css"><script type="module" src="/assets/app.js"></script></head><body><!-- unterminated</body></html>`,
        expected: /unterminated HTML comment/i,
      },
      {
        label: "CDATA / unsupported declaration must fail closed",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/assets/app.css"><script type="module" src="/assets/app.js"></script></head><body><svg><![CDATA[>]]></svg></body></html>`,
        expected: /unsupported HTML declaration/i,
      },
    ];

    let activeHtml = Buffer.from("");
    let activeManifest = {
      schema: 1,
      repository: "kandotrun/send",
      commit,
      builtAt: "2026-12-21T00:00:00.000Z",
      files: {} as Record<string, string>,
    };

    const gh = await startFixtureServer((req, res) => {
      if (req.url === `/repos/kandotrun/send/releases/tags/build-${commit.slice(0, 12)}`) {
        res.setHeader("Content-Type", "application/json");
        res.end(
          JSON.stringify({
            tag_name: `build-${commit.slice(0, 12)}`,
            draft: false,
            target_commitish: commit,
            assets: [
              {
                name: "build-manifest.json",
                browser_download_url: `${gh.origin}/download/build-manifest.json`,
              },
            ],
          }),
        );
        return;
      }
      if (req.url === "/download/build-manifest.json") {
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify(activeManifest));
        return;
      }
      res.statusCode = 404;
      res.end("not found");
    });
    servers.push(gh.server);

    const site = await startFixtureServer((req, res) => {
      res.setHeader(
        "Content-Security-Policy",
        "default-src 'none'; script-src 'self'; style-src 'self'; require-trusted-types-for 'script'",
      );
      if (req.url === "/.well-known/build-manifest.json") {
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify(activeManifest));
        return;
      }
      if (req.url === "/") {
        res.setHeader("Content-Type", "text/html");
        res.end(activeHtml);
        return;
      }
      if (req.url === "/assets/app.js") {
        res.setHeader("Content-Type", "text/javascript");
        res.end(jsBytes);
        return;
      }
      if (req.url === "/assets/app.css") {
        res.setHeader("Content-Type", "text/css");
        res.end(cssBytes);
        return;
      }
      if (req.url === "/SKILL.md") {
        res.setHeader("Content-Type", "text/markdown");
        res.end(skillBytes);
        return;
      }
      res.statusCode = 404;
      res.end("not found");
    });
    servers.push(site.server);

    for (const tc of badHtmlCases) {
      activeHtml = Buffer.from(tc.html, "utf8");
      activeManifest = {
        schema: 1,
        repository: "kandotrun/send",
        commit,
        builtAt: "2026-12-21T00:00:00.000Z",
        files: {
          "/": sha256Hex(activeHtml),
          "/assets/app.css": sha256Hex(cssBytes),
          "/assets/app.js": sha256Hex(jsBytes),
          "/SKILL.md": sha256Hex(skillBytes),
        },
      };
      await expect(
        verifyDeployment(site.origin, { githubApiBase: gh.origin, allowCustomAssetHosts: true }),
        tc.label,
      ).rejects.toThrow(tc.expected);
    }

    // Benign prose, comments, noscript fallback, textarea, and inline SVG icons must NOT trigger false positives
    activeHtml = Buffer.from(
      `<!doctype html><html><head><title>send.</title><link rel="stylesheet" href="/assets/app.css"><script type="module" src="/assets/app.js"></script></head><body><!-- Avoid javascript: URLs and <iframe> or onload= handlers --><noscript><p class="notice">JavaScript is required.</p></noscript><svg viewBox="0 0 24 24"><path d="M0 0" /></svg><textarea id="text-input"></textarea><p>javascript: URL は使用しないでください。</p></body></html>`,
      "utf8",
    );
    activeManifest = {
      schema: 1,
      repository: "kandotrun/send",
      commit,
      builtAt: "2026-12-21T00:00:00.000Z",
      files: {
        "/": sha256Hex(activeHtml),
        "/assets/app.css": sha256Hex(cssBytes),
        "/assets/app.js": sha256Hex(jsBytes),
        "/SKILL.md": sha256Hex(skillBytes),
      },
    };
    const benignOk = await verifyDeployment(site.origin, {
      githubApiBase: gh.origin,
      allowCustomAssetHosts: true,
    });
    expect(benignOk.verified).toBe(true);

    // Non-loopback plaintext HTTP GitHub API base must fail closed before sending any token
    await expect(
      verifyDeployment(site.origin, {
        githubApiBase: "http://api.github.com",
        allowCustomAssetHosts: true,
      }),
    ).rejects.toThrow(/https/i);

    // Redirecting GitHub asset download to a plaintext HTTP or untrusted host must fail closed before following the hop
    const redirectGh = await startFixtureServer((req, res) => {
      if (req.url === `/repos/kandotrun/send/releases/tags/build-${commit.slice(0, 12)}`) {
        res.setHeader("Content-Type", "application/json");
        res.end(
          JSON.stringify({
            tag_name: `build-${commit.slice(0, 12)}`,
            draft: false,
            target_commitish: commit,
            assets: [
              {
                name: "build-manifest.json",
                browser_download_url: `${redirectGh.origin}/download/hop`,
              },
            ],
          }),
        );
        return;
      }
      if (req.url === "/download/hop") {
        res.statusCode = 302;
        res.setHeader("Location", "http://github.com/downgrade/build-manifest.json");
        res.end();
        return;
      }
      res.statusCode = 404;
      res.end("not found");
    });
    servers.push(redirectGh.server);
    await expect(
      verifyDeployment(site.origin, {
        githubApiBase: redirectGh.origin,
        allowCustomAssetHosts: true,
      }),
    ).rejects.toThrow(/untrusted redirected GitHub asset host/i);
  });
});

describe("zero-dependency CLI and local stdio MCP against real Worker D1/R2", () => {
  let active: Awaited<ReturnType<typeof startWorker>> | undefined;
  let proxyServer: http.Server | undefined;
  let tempDir: string | undefined;

  afterEach(async () => {
    if (proxyServer) {
      await new Promise<void>((yes) => proxyServer!.close(() => yes()));
      proxyServer = undefined;
    }
    await active?.mf.dispose();
    active = undefined;
    if (tempDir) {
      rmSync(tempDir, { recursive: true, force: true });
      tempDir = undefined;
    }
  });

  async function startBridgedWorker() {
    active = await startWorker();
    const bridge = await startFixtureServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(Buffer.from(c));
      const body = chunks.length > 0 ? Buffer.concat(chunks) : undefined;
      const headers: Record<string, string> = {};
      for (const [k, v] of Object.entries(req.headers)) {
        if (typeof v === "string") headers[k] = v;
      }
      const targetUrl = `${bridge.origin}${req.url ?? "/"}`;
      headers.Host = new URL(bridge.origin).host;
      const response = await active!.mf.dispatchFetch(targetUrl, {
        method: req.method,
        headers,
        body: req.method === "GET" || req.method === "HEAD" ? undefined : body,
      });
      res.statusCode = response.status;
      response.headers.forEach((value, key) => {
        res.setHeader(key, value);
      });
      res.end(Buffer.from(await response.arrayBuffer()));
    });
    proxyServer = bridge.server;
    await active.mf.dispatchFetch(`${bridge.origin}/__test/config`, {
      method: "POST",
      body: JSON.stringify({ APP_ORIGIN: bridge.origin }),
    });
    return bridge.origin;
  }

  it("CLI supports burn-after-read + passphrase via env/stdin without burning on inspect or wrong passphrase", async () => {
    const origin = await startBridgedWorker();
    const secretText = "API_KEY=live-synthetic-test-value-12345";

    const sendRes = await runCli(
      [
        "--origin",
        origin,
        "--allow-unverified-local",
        "--burn",
        "--ttl",
        "1h",
        "--passphrase-env",
        "SEND_PASSPHRASE",
        "--passphrase-iterations",
        "100000",
        "--json",
      ],
      {
        stdin: secretText,
        env: { SEND_PASSPHRASE: "separate-channel-code" },
      },
    );
    expect(sendRes.code, sendRes.stderr).toBe(0);
    const created = JSON.parse(sendRes.stdout) as { readUrl: string; manageUrl: string };
    expect(created.readUrl).toContain(`${origin}/#r=`);

    // 1. Inspect via stdin (does NOT burn!)
    const inspectRes = await runCli(
      ["inspect", "--url-stdin", "--allow-unverified-local", "--json"],
      { stdin: `${created.readUrl}\n` },
    );
    expect(inspectRes.code, inspectRes.stderr).toBe(0);
    const inspected = JSON.parse(inspectRes.stdout) as {
      burnAfterRead: boolean;
      hasPassphrase: boolean;
    };
    expect(inspected.burnAfterRead).toBe(true);
    expect(inspected.hasPassphrase).toBe(true);

    // 2. Wrong passphrase fails cleanly WITHOUT burning and WITHOUT leaking URL fragment
    const badGet = await runCli(
      [
        "get",
        "--url-env",
        "SEND_URL",
        "--passphrase-env",
        "SEND_PASSPHRASE",
        "--allow-unverified-local",
      ],
      { env: { SEND_URL: created.readUrl, SEND_PASSPHRASE: "wrong-code" } },
    );
    expect(badGet.code).not.toBe(0);
    expect(badGet.stderr).not.toContain(created.readUrl.split("#r=")[1]!);

    // 3. Correct passphrase succeeds and decrypts exact text
    const goodGet = await runCli(
      [
        "get",
        "--url-env",
        "SEND_URL",
        "--passphrase-env",
        "SEND_PASSPHRASE",
        "--allow-unverified-local",
      ],
      { env: { SEND_URL: created.readUrl, SEND_PASSPHRASE: "separate-channel-code" } },
    );
    expect(goodGet.code, goodGet.stderr).toBe(0);
    expect(goodGet.stdout).toBe(secretText);

    // 4. Second get fails (burned -> 404)
    const secondGet = await runCli(
      [
        "get",
        "--url-env",
        "SEND_URL",
        "--passphrase-env",
        "SEND_PASSPHRASE",
        "--allow-unverified-local",
      ],
      { env: { SEND_URL: created.readUrl, SEND_PASSPHRASE: "separate-channel-code" } },
    );
    expect(secondGet.code).not.toBe(0);
  });

  it("local stdio MCP prepares pending transfer, waits for passkey approval, inspects & receives safely with path sanitization", async () => {
    const origin = await startBridgedWorker();
    tempDir = mkdtempSync(join(tmpdir(), "send-mcp-test-"));
    const srcFile = join(tempDir, "payload.bin");
    const outDir = join(tempDir, "received");
    const payload = Buffer.from("synthetic-binary-content-0123456789", "utf8");
    writeFileSync(srcFile, payload);

    // Register a passkey on the bridged worker first
    const regOptRes = await fetch(`${origin}/api/passkeys/register/options`, {
      method: "POST",
      headers: { Origin: origin, "Content-Type": "application/json" },
      body: JSON.stringify({ label: "MCP Owner Key" }),
    });
    const regOpt = (await regOptRes.json()) as {
      challengeId: string;
      options: { challenge: string; rp: { id: string } };
    };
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
    const rpId = new URL(origin).hostname;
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
    const attObj = cborMap([
      [cborText("fmt"), cborText("none")],
      [cborText("attStmt"), cborMap([])],
      [cborText("authData"), cborBytes(authData)],
    ]);
    const regClientData = new TextEncoder().encode(
      JSON.stringify({
        type: "webauthn.create",
        challenge: regOpt.options.challenge,
        origin,
        crossOrigin: false,
      }),
    );
    const regVerifyRes = await fetch(`${origin}/api/passkeys/register/verify`, {
      method: "POST",
      headers: { Origin: origin, "Content-Type": "application/json" },
      body: JSON.stringify({
        challengeId: regOpt.challengeId,
        response: {
          id: credIdB64,
          rawId: credIdB64,
          type: "public-key",
          response: {
            clientDataJSON: encodeBase64Url(regClientData),
            attestationObject: encodeBase64Url(attObj),
          },
        },
      }),
    });
    expect(regVerifyRes.status).toBe(201);

    // 1. Prepare send via stdio MCP (with dangerous traversal filename to test receive sanitization!)
    const prepResponses = await callMcpStdio(
      [
        { jsonrpc: "2.0", id: 1, method: "initialize", params: {} },
        { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} },
        {
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: {
            name: "prepare_send",
            arguments: {
              filePath: srcFile,
              name: "../../evil.sh",
              burnAfterRead: true,
              ttlSeconds: 3600,
              origin,
            },
          },
        },
      ],
      { SEND_ALLOW_UNVERIFIED_LOCAL: "1" },
    );
    const toolList = (prepResponses[1]!.result as { tools: Array<{ name: string }> }).tools.map(
      (t) => t.name,
    );
    expect(toolList).toEqual(
      expect.arrayContaining([
        "prepare_send",
        "check_send_status",
        "cancel_send",
        "inspect_send",
        "receive_send",
        "verify_deployment",
      ]),
    );
    const prepData = JSON.parse(
      (prepResponses[2]!.result as { content: Array<{ text: string }> }).content[0]!.text,
    ) as {
      transferId: string;
      state: string;
      approvalUrl: string;
      readUrl: string;
      manageUrl: string;
    };
    expect(prepData.state).toBe("pending_approval");
    expect(prepData.approvalUrl).toContain(`${origin}/#a=`);

    // Extract approvalToken & approve with passkey
    const approvalParts = prepData.approvalUrl.split("#a=")[1]!.split(".");
    const approvalToken = approvalParts[1]!;
    const apprOptRes = await fetch(
      `${origin}/api/transfers/${prepData.transferId}/approval/options`,
      {
        method: "POST",
        headers: {
          Origin: origin,
          Authorization: `Bearer ${approvalToken}`,
          "Content-Type": "application/json",
        },
        body: "{}",
      },
    );
    const apprOpt = (await apprOptRes.json()) as {
      challengeId: string;
      options: { challenge: string };
    };
    const assertAuthData = concatBytes(
      rpIdHash,
      new Uint8Array([0x05]),
      new Uint8Array([0, 0, 0, 1]),
    );
    const assertClientData = new TextEncoder().encode(
      JSON.stringify({
        type: "webauthn.get",
        challenge: apprOpt.options.challenge,
        origin,
        crossOrigin: false,
      }),
    );
    const assertClientHash = new Uint8Array(
      await crypto.subtle.digest("SHA-256", assertClientData),
    );
    const rawSig = new Uint8Array(
      await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        pair.privateKey,
        concatBytes(assertAuthData, assertClientHash),
      ),
    );
    const apprVerifyRes = await fetch(
      `${origin}/api/transfers/${prepData.transferId}/approval/verify`,
      {
        method: "POST",
        headers: {
          Origin: origin,
          Authorization: `Bearer ${approvalToken}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          challengeId: apprOpt.challengeId,
          response: {
            id: credIdB64,
            rawId: credIdB64,
            type: "public-key",
            response: {
              authenticatorData: encodeBase64Url(assertAuthData),
              clientDataJSON: encodeBase64Url(assertClientData),
              signature: encodeBase64Url(rawToDerP256(rawSig)),
            },
          },
        }),
      },
    );
    expect(apprVerifyRes.status).toBe(200);

    // 2. Inspect + Receive via stdio MCP
    const recvResponses = await callMcpStdio(
      [
        {
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "inspect_send", arguments: { readUrl: prepData.readUrl } },
        },
        {
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: {
            name: "receive_send",
            arguments: { readUrl: prepData.readUrl, outputDir: outDir },
          },
        },
      ],
      { SEND_ALLOW_UNVERIFIED_LOCAL: "1" },
    );

    const inspected = JSON.parse(
      (recvResponses[0]!.result as { content: Array<{ text: string }> }).content[0]!.text,
    ) as {
      passkeySignature: { signed: boolean; verified: boolean; label: string };
      safeName: string;
      burnAfterRead: boolean;
    };
    expect(inspected.passkeySignature.signed).toBe(true);
    expect(inspected.passkeySignature.verified).toBe(true);
    expect(inspected.passkeySignature.label).toBe("MCP Owner Key");
    expect(inspected.burnAfterRead).toBe(true);
    expect(inspected.safeName).not.toContain("..");
    expect(inspected.safeName).not.toContain("/");

    const received = JSON.parse(
      (recvResponses[1]!.result as { content: Array<{ text: string }> }).content[0]!.text,
    ) as {
      savedPath: string;
      untrustedContent: boolean;
      passkeySignature: { verified: boolean };
    };
    expect(received.untrustedContent).toBe(true);
    expect(received.passkeySignature.verified).toBe(true);
    expect(received.savedPath.startsWith(`${outDir}/`)).toBe(true);
    expect(readFileSync(received.savedPath)).toEqual(payload);
    // Decrypted output files must be created with owner-only 0600 permissions
    expect(statSync(received.savedPath).mode & 0o777).toBe(0o600);
  });

  it("rejects inconsistent manifest bounds, symlink outputs without burning, and malformed MCP inputs", async () => {
    const origin = await startBridgedWorker();
    tempDir = mkdtempSync(join(tmpdir(), "send-hardening-test-"));

    // 1. Upload a burn-after-read text transfer via CLI
    const secretText = "burn-protected-payload-123";
    const sendRes = await runCli(
      ["--origin", origin, "--allow-unverified-local", "--burn", "--ttl", "1h", "--json"],
      { stdin: secretText },
    );
    expect(sendRes.code, sendRes.stderr).toBe(0);
    const created = JSON.parse(sendRes.stdout) as { readUrl: string; manageUrl: string };

    // 2. Refusing a symlink (including dangling symlink) --out target must NOT burn the transfer
    const danglingLink = join(tempDir, "dangling-link.txt");
    symlinkSync(join(tempDir, "never-create-me.txt"), danglingLink);
    const symlinkGet = await runCli(
      ["get", "--url-env", "SEND_URL", "--out", danglingLink, "--allow-unverified-local"],
      { env: { SEND_URL: created.readUrl } },
    );
    expect(symlinkGet.code).not.toBe(0);
    expect(symlinkGet.stderr).toMatch(/シンボリックリンク/);

    // 3. MCP receive_send rejects non-integer maxInlineTextBytes (cannot bypass inline cap with NaN)
    //    and handles malformed JSON-RPC envelopes/params with -32600 / -32602 without crashing
    const mcpResponses = await callMcpStdio(
      [
        {
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: {
            name: "receive_send",
            arguments: { readUrl: created.readUrl, maxInlineTextBytes: "unlimited" },
          },
        },
        {
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: {
            name: "check_send_status",
            arguments: { manageUrl: created.manageUrl, waitSeconds: "forever" },
          },
        },
      ],
      { SEND_ALLOW_UNVERIFIED_LOCAL: "1" },
    );
    expect((mcpResponses[0]!.result as { isError?: boolean }).isError).toBe(true);
    expect(
      (mcpResponses[0]!.result as { content: Array<{ text: string }> }).content[0]!.text,
    ).toMatch(/maxInlineTextBytes には整数/);
    expect((mcpResponses[1]!.result as { isError?: boolean }).isError).toBe(true);
    expect(
      (mcpResponses[1]!.result as { content: Array<{ text: string }> }).content[0]!.text,
    ).toMatch(/waitSeconds には整数/);

    // 4. Malformed JSON-RPC envelopes (`null`, wrong jsonrpc version, invalid id type, non-object params)
    //    return strict -32600 / -32602 responses without echoing invalid id or crashing
    const invalidRpc = await new Promise<Array<Record<string, unknown>>>(
      (resolvePromise, reject) => {
        const child = spawn(process.execPath, [resolve("bin/send-mcp.mjs")], {
          stdio: ["pipe", "pipe", "pipe"],
        });
        let buf = "";
        let stderr = "";
        const out: Array<Record<string, unknown>> = [];
        child.stdout.on("data", (d) => {
          buf += d.toString("utf8");
          const lines = buf.split("\n");
          buf = lines.pop() ?? "";
          for (const line of lines) {
            if (!line.trim()) continue;
            out.push(JSON.parse(line) as Record<string, unknown>);
            if (out.length >= 6) child.stdin.end();
          }
        });
        child.stderr.on("data", (d) => {
          stderr += d.toString("utf8");
        });
        child.on("close", (code) => {
          if (out.length < 6) reject(new Error(`MCP exited (${code}): ${stderr}`));
          else resolvePromise(out);
        });
        child.stdin.write("null\n");
        child.stdin.write(`${JSON.stringify({ jsonrpc: "1.0", id: 1, method: "ping" })}\n`);
        child.stdin.write(`${JSON.stringify({ id: { x: 1 }, method: 3 })}\n`);
        child.stdin.write(
          `${JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: null })}\n`,
        );
        child.stdin.write(
          `${JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: [] })}\n`,
        );
        child.stdin.write(
          `${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n`,
        );
        child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id: 9, method: "ping" })}\n`);
      },
    );
    expect(invalidRpc[0]!.id).toBeNull();
    expect((invalidRpc[0]!.error as { code: number }).code).toBe(-32600);
    expect(invalidRpc[1]!.id).toBe(1);
    expect((invalidRpc[1]!.error as { code: number }).code).toBe(-32600);
    expect(invalidRpc[2]!.id).toBeNull();
    expect((invalidRpc[2]!.error as { code: number }).code).toBe(-32600);
    expect(invalidRpc[3]!.id).toBe(2);
    expect((invalidRpc[3]!.error as { code: number }).code).toBe(-32602);
    expect(invalidRpc[4]!.id).toBe(3);
    expect((invalidRpc[4]!.error as { code: number }).code).toBe(-32602);
    expect(invalidRpc[5]!.id).toBe(9);

    // 5. Original burn-after-read transfer is still intact and saves with 0600 inside outputDir,
    //    skipping a pre-existing dangling symlink sharing the target filename via atomic wx creation
    const recvDir = join(tempDir, "recv");
    mkdirSync(recvDir, { recursive: true });
    const outsideTarget = join(tempDir, "outside-victim.txt");
    symlinkSync(outsideTarget, join(recvDir, "文章.txt"));
    const goodGet = await runCli(
      ["get", "--url-env", "SEND_URL", "--out", recvDir, "--allow-unverified-local", "--json"],
      { env: { SEND_URL: created.readUrl } },
    );
    expect(goodGet.code, goodGet.stderr).toBe(0);
    const savedInfo = JSON.parse(goodGet.stdout) as { savedPath: string; safeName: string };
    expect(savedInfo.savedPath).toBe(join(recvDir, "文章-1.txt"));
    expect(readFileSync(savedInfo.savedPath, "utf8")).toBe(secretText);
    expect(statSync(savedInfo.savedPath).mode & 0o777).toBe(0o600);
    expect(existsSync(outsideTarget)).toBe(false);

    // 6. Crafted manifest with inconsistent size/chunkCount is rejected in inspectTransfer before any chunk download
    const bogusTransfer = await runCli(["--origin", origin, "--allow-unverified-local", "--json"], {
      stdin: "placeholder",
    });
    expect(bogusTransfer.code).toBe(0);
    const { readUrl: validUrl } = JSON.parse(bogusTransfer.stdout) as { readUrl: string };
    const hashParts = validUrl.split("#r=")[1]!.split(".");
    const bogusId = hashParts[0]!;
    const bogusKey = hashParts[2]!;
    const keyBytes = Buffer.from(bogusKey, "base64url");
    const rootHkdf = await crypto.subtle.importKey("raw", keyBytes, "HKDF", false, ["deriveKey"]);
    const manifestKey = await crypto.subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: new TextEncoder().encode(bogusId),
        info: new TextEncoder().encode("send/v2/manifest"),
      },
      rootHkdf,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt"],
    );
    const bogusManifest = {
      version: 2,
      id: bogusId,
      kind: "text",
      name: "bad.txt",
      mime: "text/plain",
      size: 100,
      chunkCount: 5,
      chunkBytes: 4_194_304,
      ttlSeconds: 3600,
      burnAfterRead: false,
      hasPassphrase: false,
    };
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(
      await crypto.subtle.encrypt(
        {
          name: "AES-GCM",
          iv: nonce,
          additionalData: new TextEncoder().encode(`send/v2/${bogusId}/manifest/0/0`),
          tagLength: 128,
        },
        manifestKey,
        new TextEncoder().encode(JSON.stringify(bogusManifest)),
      ),
    );
    const envBytes = new Uint8Array(12 + ct.length);
    envBytes.set(nonce, 0);
    envBytes.set(ct, 12);
    const manifestSha256 = encodeBase64Url(
      new Uint8Array(await crypto.subtle.digest("SHA-256", envBytes)),
    );
    const bogusServer = await startFixtureServer((_req, res) => {
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({
          id: bogusId,
          version: 2,
          encryptedManifest: encodeBase64Url(envBytes),
          manifestSha256,
          cipherBytes: 100 + 28 * 5,
          chunkCount: 5,
          ttlSeconds: 3600,
          burnAfterRead: false,
          expiresAt: Date.now() + 60_000,
        }),
      );
    });
    try {
      const bogusReadUrl = `${bogusServer.origin}/#r=${hashParts.join(".")}`;
      const inspectBogus = await runCli(
        ["inspect", "--url-env", "SEND_URL", "--allow-unverified-local"],
        { env: { SEND_URL: bogusReadUrl } },
      );
      expect(inspectBogus.code).not.toBe(0);
      expect(inspectBogus.stderr).toMatch(/マニフェストのメタデータが一致しません/);
    } finally {
      await new Promise<void>((yes) => bogusServer.server.close(() => yes()));
    }

    // 7. Overlong UTF-8 filename (> 255 bytes on POSIX) fails BEFORE claiming a burn-after-read transfer,
    //    and explicit --out onto an existing 0644 file tightens permissions to 0600 before writing
    const longName = `${"あ".repeat(100)}.txt`;
    const longSend = await runCli(
      [
        "--origin",
        origin,
        "--allow-unverified-local",
        "--burn",
        "--ttl",
        "1h",
        "--name",
        longName,
        "--json",
      ],
      { stdin: "must-not-burn-on-enametoolong" },
    );
    expect(longSend.code, longSend.stderr).toBe(0);
    const longCreated = JSON.parse(longSend.stdout) as { readUrl: string };
    const longDir = join(tempDir, "long-dir");
    mkdirSync(longDir, { recursive: true });
    const longDirGet = await runCli(
      ["get", "--url-env", "SEND_URL", "--out", longDir, "--allow-unverified-local"],
      { env: { SEND_URL: longCreated.readUrl } },
    );
    expect(longDirGet.code).not.toBe(0);
    expect(longDirGet.stderr).toMatch(/ファイル名が長すぎる/);

    const existingOut = join(tempDir, "existing-0644.txt");
    writeFileSync(existingOut, "old-content");
    chmodSync(existingOut, 0o644);
    const recoverGet = await runCli(
      ["get", "--url-env", "SEND_URL", "--out", existingOut, "--allow-unverified-local"],
      { env: { SEND_URL: longCreated.readUrl } },
    );
    expect(recoverGet.code, recoverGet.stderr).toBe(0);
    expect(readFileSync(existingOut, "utf8")).toBe("must-not-burn-on-enametoolong");
    expect(statSync(existingOut).mode & 0o777).toBe(0o600);

    // 8. Directory receive handles > 1,000 existing colliding filenames without losing a burn-after-read transfer
    const busyDir = join(tempDir, "busy-dir");
    mkdirSync(busyDir, { recursive: true });
    writeFileSync(join(busyDir, "文章.txt"), "");
    for (let i = 1; i <= 1000; i++) {
      writeFileSync(join(busyDir, `文章-${i}.txt`), "");
    }
    const busySend = await runCli(
      ["--origin", origin, "--allow-unverified-local", "--burn", "--ttl", "1h", "--json"],
      { stdin: "slot-1001-payload" },
    );
    expect(busySend.code, busySend.stderr).toBe(0);
    const busyCreated = JSON.parse(busySend.stdout) as { readUrl: string };
    const busyGet = await runCli(
      ["get", "--url-env", "SEND_URL", "--out", busyDir, "--allow-unverified-local", "--json"],
      { env: { SEND_URL: busyCreated.readUrl } },
    );
    expect(busyGet.code, busyGet.stderr).toBe(0);
    const busySaved = JSON.parse(busyGet.stdout) as { savedPath: string; safeName: string };
    expect(busySaved.safeName).toBe("文章-1001.txt");
    expect(readFileSync(busySaved.savedPath, "utf8")).toBe("slot-1001-payload");
    expect(statSync(busySaved.savedPath).mode & 0o777).toBe(0o600);

    // 9. Symlinked outputDir is pinned to its pre-validated realpath even if retargeted mid-download
    const dirA = join(tempDir, "dir-a");
    const dirB = join(tempDir, "dir-b");
    const linkDir = join(tempDir, "dir-link");
    mkdirSync(dirA, { recursive: true });
    mkdirSync(dirB, { recursive: true });
    symlinkSync(dirA, linkDir);
    const pinSend = await runCli(["--origin", origin, "--allow-unverified-local", "--json"], {
      stdin: "pinned-dir-payload",
    });
    expect(pinSend.code, pinSend.stderr).toBe(0);
    const pinCreated = JSON.parse(pinSend.stdout) as { readUrl: string };
    let retargeted = false;
    const swapProxy = await startFixtureServer(async (req, res) => {
      if (!retargeted && req.url?.includes("/chunks/0")) {
        retargeted = true;
        unlinkSync(linkDir);
        symlinkSync(dirB, linkDir);
      }
      const upstream = await fetch(`${origin}${req.url ?? "/"}`, {
        method: req.method,
        headers: {
          ...(req.headers.authorization ? { Authorization: req.headers.authorization } : {}),
          ...(req.headers["content-type"] ? { "Content-Type": req.headers["content-type"] } : {}),
          Origin: origin,
        },
        body: req.method === "GET" || req.method === "HEAD" ? undefined : "{}",
      });
      res.statusCode = upstream.status;
      upstream.headers.forEach((value, key) => {
        res.setHeader(key, value);
      });
      res.end(Buffer.from(await upstream.arrayBuffer()));
    });
    try {
      const proxiedUrl = pinCreated.readUrl.replace(origin, swapProxy.origin);
      const pinResponses = await callMcpStdio(
        [
          {
            jsonrpc: "2.0",
            id: 1,
            method: "tools/call",
            params: {
              name: "receive_send",
              arguments: { readUrl: proxiedUrl, outputDir: linkDir },
            },
          },
        ],
        { SEND_ALLOW_UNVERIFIED_LOCAL: "1" },
      );
      const pinPayload = pinResponses[0]?.result as
        | { content?: Array<{ text?: string }> }
        | undefined;
      const pinResult = JSON.parse(pinPayload?.content?.[0]?.text ?? "{}") as {
        savedPath: string;
      };
      expect(retargeted).toBe(true);
      expect(pinResult.savedPath).toBe(join(dirA, "文章.txt"));
      expect(existsSync(join(dirB, "文章.txt"))).toBe(false);
    } finally {
      await new Promise<void>((yes) => swapProxy.server.close(() => yes()));
    }
  });
});

describe("CLI flag validation fails closed before any network access or burn", () => {
  const LOCAL = "http://127.0.0.1:1";
  const READ_URL = "https://send.2-38.com/r/AAAAAAAAAAAAAAAAAAAAAAAA#k";

  // Previously a value flag without its value silently became `true`, so
  // `--passphrase` dropped the passphrase, `--file` fell back to stdin and
  // `--out` streamed (and burned) the plaintext to stdout.
  it.each([
    "--passphrase",
    "--passphrase-env",
    "--passphrase-file",
    "--passphrase-iterations",
    "--file",
    "--name",
    "--ttl",
    "--origin",
  ])("rejects bare %s on put with a Japanese error and exit code 1", async (flag) => {
    const res = await runCli([flag], { stdin: "secret" });
    expect(res.code).toBe(1);
    expect(res.stderr).toContain(`${flag} には値を指定してください`);
    expect(res.stdout).toBe("");
  });

  it("rejects bare --out on get without contacting the server or consuming the transfer", async () => {
    const res = await runCli(["get", READ_URL, "--out"]);
    expect(res.code).toBe(1);
    expect(res.stderr).toContain("--out には値を指定してください");
    expect(res.stdout).toBe("");
  });

  it("treats a following flag as a missing value instead of swallowing or ignoring it", async () => {
    const res = await runCli(["get", READ_URL, "--out", "--json"]);
    expect(res.code).toBe(1);
    expect(res.stderr).toContain("--out には値を指定してください");
  });

  it("supports --flag=value syntax instead of silently ignoring it", async () => {
    const res = await runCli(["--ttl=3h", "--origin", LOCAL, "--allow-unverified-local"], {
      stdin: "secret",
    });
    expect(res.code).toBe(1);
    expect(res.stderr).toContain("Invalid --ttl");
  });

  it("accepts a valid inline value and reaches the upload stage", async () => {
    const res = await runCli(["--ttl=1h", "--origin", LOCAL, "--allow-unverified-local"], {
      stdin: "secret",
    });
    expect(res.code).toBe(1);
    expect(res.stderr).not.toContain("Invalid --ttl");
    expect(res.stderr).not.toContain("には値を指定してください");
    expect(res.stderr).toContain("fetch failed");
  });

  it("passes inline values to the flag handler (env var name from --passphrase-env=NAME)", async () => {
    const res = await runCli(
      [
        "--passphrase-env=SEND_TEST_UNSET_PASSPHRASE",
        "--origin",
        LOCAL,
        "--allow-unverified-local",
      ],
      { stdin: "secret", env: { SEND_TEST_UNSET_PASSPHRASE: "" } },
    );
    expect(res.code).toBe(1);
    expect(res.stderr).not.toContain("には値を指定してください");
  });

  it("rejects values attached to boolean flags", async () => {
    const res = await runCli(["--burn=false", "--origin", LOCAL, "--allow-unverified-local"], {
      stdin: "secret",
    });
    expect(res.code).toBe(1);
    expect(res.stderr).toContain("--burn は値を取りません");
  });
});
