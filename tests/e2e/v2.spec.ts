import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { expect, test } from "@playwright/test";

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
    if (opts.stdin !== undefined) child.stdin.write(opts.stdin);
    child.stdin.end();
  });
}

async function enableVirtualPasskey(page: import("@playwright/test").Page) {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  return { cdp, authenticatorId };
}

test.describe("send v2 E2E", () => {
  test("spec: burn-after-read scrubs #fragment from URL bar, delivers once, and 404s on second read", async ({
    page,
    context,
  }) => {
    const secret = "1回限りで消える秘密トークン: sk_test_burn_only";
    await page.goto("/");
    await page.getByRole("tab", { name: "文章", exact: true }).click();
    await page.locator("#text-input").fill(secret);
    await page.locator("#burn-after-read").check();
    await page.locator("#send-button").click();
    await expect(page.locator("#read-link")).toHaveValue(/#r=/);
    await expect(page.locator("#created-badges")).toContainText("1回閲覧で自動消滅");
    const readUrl = await page.locator("#read-link").inputValue();

    // First recipient: URL fragment key is immediately scrubbed to #r
    const first = await context.newPage();
    await first.goto(readUrl);
    await expect(first.locator("#receiver-download")).toBeEnabled();
    expect(first.url()).toMatch(/#r$/);
    expect(first.url()).not.toContain(readUrl.split("#r=")[1] ?? "x");
    await first.locator("#receiver-download").click();
    await expect(first.locator("#received-text")).toHaveText(secret);

    // Second recipient: must be burned (404 -> invalid view)
    const second = await context.newPage();
    await second.goto(readUrl);
    await expect(second.locator("#invalid-view")).toBeVisible();
    await expect(second.locator("#receiver-download")).not.toBeVisible();
  });

  test("spec: passphrase + burn-after-read rejects wrong passphrase without burning, then succeeds once", async ({
    page,
    context,
  }) => {
    const secret = "合言葉で守られた環境変数: DATABASE_URL=postgres://fixture";
    const passphrase = "separate-channel-passphrase-2026";
    await page.goto("/");
    await page.getByRole("tab", { name: "文章", exact: true }).click();
    await page.locator("#text-input").fill(secret);
    await page.locator("#burn-after-read").check();
    await page.locator("#use-passphrase").check();
    await page.locator("#passphrase-input").fill(passphrase);
    await page.locator("#send-button").click();
    await expect(page.locator("#read-link")).toHaveValue(/#r=/);
    const readUrl = await page.locator("#read-link").inputValue();

    // Recipient opens link -> passphrase prompt appears; wrong passphrase fails without burning
    const recipient = await context.newPage();
    await recipient.goto(readUrl);
    await expect(recipient.locator("#receiver-passphrase-panel")).toBeVisible();
    await recipient.locator("#receiver-passphrase").fill("wrong-passphrase");
    await recipient.locator("#unlock-passphrase").click();
    await expect(recipient.locator("#status")).toHaveAttribute("data-state", "error");
    await expect(recipient.locator("#status-detail")).toContainText("消費されていません");

    // Right passphrase unlocks & downloads once
    await recipient.locator("#receiver-passphrase").fill(passphrase);
    await recipient.locator("#unlock-passphrase").click();
    await expect(recipient.locator("#receiver-download")).toBeEnabled();
    await recipient.locator("#receiver-download").click();
    await expect(recipient.locator("#received-text")).toHaveText(secret);

    // Now burned -> second attempt gets invalid/404
    const second = await context.newPage();
    await second.goto(readUrl);
    await expect(second.locator("#invalid-view")).toBeVisible();
  });

  test("spec: agent CLI prepare (404 while pending) -> browser passkey sign -> verified receive by browser & CLI, plus reject path", async ({
    page,
    context,
    baseURL,
  }) => {
    if (!baseURL) throw new Error("baseURL missing");
    const secret = "AGENT_PREPARED_SECRET=passkey-signed-e2e-ok";

    // 1. Agent CLI prepares pending_approval transfer
    const prep = await runCli(
      [
        "--origin",
        baseURL,
        "--allow-unverified-local",
        "--approve",
        "--no-wait",
        "--ttl",
        "1h",
        "--name",
        "agent-env.txt",
        "--json",
      ],
      { stdin: secret },
    );
    expect(prep.code, prep.stderr).toBe(0);
    const prepared = JSON.parse(prep.stdout) as {
      id: string;
      state: string;
      approvalUrl: string;
      readUrl: string;
      manageUrl: string;
      manifestSha256: string;
    };
    expect(prepared.state).toBe("pending_approval");

    // 2. While pending_approval, readUrl MUST be 404 (both CLI and browser!)
    const cliEarly = await runCli(["get", "--url-env", "SEND_URL", "--allow-unverified-local"], {
      env: { SEND_URL: prepared.readUrl },
    });
    expect(cliEarly.code).not.toBe(0);

    // 3. User opens approvalUrl in browser with virtual WebAuthn passkey
    await enableVirtualPasskey(page);
    await page.goto(prepared.approvalUrl);
    await expect(page.locator("#approval-view")).toBeVisible();
    // Approval URL fragment secret is scrubbed immediately to #a
    expect(page.url()).toMatch(/#a$/);
    await expect(page.locator("#approval-name")).toHaveText("agent-env.txt");
    await expect(page.locator("#approval-manifest-sha")).toHaveText(prepared.manifestSha256);

    // Preview text locally before signing
    await page.locator("#approval-preview-button").click();
    await expect(page.locator("#approval-preview-text")).toHaveText(secret);

    // Register virtual passkey (no email) & sign approval
    await page.locator("#approval-register-passkey").click();
    await expect(page.locator("#status")).toHaveAttribute("data-state", "success");
    await expect(page.locator("#status")).toContainText("パスキーを登録しました");

    await page.locator("#approval-sign-button").click();
    await expect(page.locator("#approval-issued-panel")).toBeVisible();
    await expect(page.locator("#approval-read-link")).toHaveValue(prepared.readUrl);

    // 4. Recipient browser verifies passkey signature badge & decrypts exact text
    const recipient = await context.newPage();
    await recipient.goto(prepared.readUrl);
    await expect(recipient.locator("#receiver-signature")).toBeVisible();
    await expect(recipient.locator("#receiver-signature")).toHaveClass(/is-verified/);
    await expect(recipient.locator("#receiver-signature-title")).toContainText(
      "パスキーで署名済み",
    );
    await recipient.locator("#receiver-download").click();
    await expect(recipient.locator("#received-text")).toHaveText(secret);

    // 5. Recipient CLI also independently verifies passkey signature via Web Crypto & decrypts!
    const cliRecv = await runCli(
      ["get", "--url-env", "SEND_URL", "--allow-unverified-local", "--json"],
      { env: { SEND_URL: prepared.readUrl } },
    );
    expect(cliRecv.code, cliRecv.stderr).toBe(0);
    const cliRecvJson = JSON.parse(cliRecv.stdout) as {
      text: string;
      passkeySignature: { signed: boolean; verified: boolean; keyFingerprint: string };
    };
    expect(cliRecvJson.text).toBe(secret);
    expect(cliRecvJson.passkeySignature.signed).toBe(true);
    expect(cliRecvJson.passkeySignature.verified).toBe(true);
    expect(cliRecvJson.passkeySignature.keyFingerprint).toMatch(/^sha256:/);

    // 6. Browser direct passkey-signed send also works!
    await page.goto("/");
    await page.getByRole("tab", { name: "文章", exact: true }).click();
    await page.locator("#text-input").fill("direct-browser-passkey-signed");
    await page.locator("#use-passkey").check();
    await page.locator("#send-button").click();
    await expect(page.locator("#created-view")).toBeVisible();
    await expect(page.locator("#created-badges")).toContainText("パスキー署名済み");

    // 7. Approval rejection immediately revokes & denies read
    const prep2 = await runCli(
      ["--origin", baseURL, "--allow-unverified-local", "--approve", "--no-wait", "--json"],
      { stdin: "reject-me-secret" },
    );
    expect(prep2.code).toBe(0);
    const p2 = JSON.parse(prep2.stdout) as {
      approvalUrl: string;
      readUrl: string;
      manageUrl: string;
    };
    await page.goto(p2.approvalUrl);
    await expect(page.locator("#approval-view")).toBeVisible();
    await page.locator("#approval-reject-button").click();
    await expect(page.locator("#status")).toHaveAttribute("data-state", "success");
    await expect(page.locator("#status")).toContainText("即時削除");

    const statusRes = await runCli(
      ["status", "--url-env", "SEND_URL", "--allow-unverified-local"],
      { env: { SEND_URL: p2.manageUrl } },
    );
    expect(statusRes.code).toBe(0);
    expect(JSON.parse(statusRes.stdout).state).toBe("revoked");
  });

  test("spec: /SKILL.md, /.well-known/mcp.json, /mcp SEP-2640, build-manifest verify, headers, and responsive 375px/1280px", async ({
    page,
    request,
    baseURL,
  }) => {
    if (!baseURL) throw new Error("baseURL missing");
    const expectedSkill = readFileSync("skills/send/SKILL.md", "utf8");

    for (const path of [
      "/",
      "/SKILL.md",
      "/.well-known/mcp.json",
      "/.well-known/build-manifest.json",
    ]) {
      const res = await request.get(path);
      expect(res.ok(), `GET ${path} failed`).toBe(true);
      const headers = res.headers();
      expect(headers["content-security-policy"]).toContain("require-trusted-types-for 'script'");
      expect(headers["content-security-policy"]).not.toContain("unsafe-inline");
      expect(headers["strict-transport-security"]).toContain("max-age=");
      expect(headers["cache-control"]).toContain("no-store");
      expect(headers["referrer-policy"]).toBe("no-referrer");
      expect(headers["access-control-allow-origin"]).toBeUndefined();
    }

    const skillRes = await request.get("/SKILL.md");
    expect(await skillRes.text()).toBe(expectedSkill);

    const mcpSkills = await request.post("/mcp", {
      headers: { "Content-Type": "application/json" },
      data: { jsonrpc: "2.0", id: 1, method: "skills/list", params: {} },
    });
    expect(mcpSkills.status()).toBe(200);
    const mcpJson = (await mcpSkills.json()) as { result: { skills: Array<{ name: string }> } };
    expect(mcpJson.result.skills[0]?.name).toBe("send");

    // CLI fail-closed verifier verifies the real live local dev server against dist/web build-manifest.json
    const verifyRes = await runCli([
      "verify",
      "--origin",
      baseURL,
      "--trust-manifest",
      resolve("dist/web/.well-known/build-manifest.json"),
      "--json",
    ]);
    expect(verifyRes.code, verifyRes.stderr).toBe(0);
    expect(JSON.parse(verifyRes.stdout).verified).toBe(true);

    // Responsive 375px mobile & 1280px desktop: 0 horizontal overflow & 0 CSP/Trusted Types violations
    await page.addInitScript(() => {
      const seen: string[] = [];
      Object.defineProperty(window, "__cspViolations", { value: seen });
      document.addEventListener("securitypolicyviolation", (event) =>
        seen.push(`${event.violatedDirective} ${event.blockedURI}`),
      );
    });
    for (const viewport of [
      { width: 375, height: 812 },
      { width: 1280, height: 800 },
    ]) {
      await page.setViewportSize(viewport);
      await page.goto("/");
      await expect(page.locator("#send-button")).toBeVisible();
      // Japanese default under ja-JP locale without writing localStorage
      await expect(page.locator("#lang-toggle")).toHaveText("English");
      expect(await page.evaluate(() => localStorage.length)).toBe(0);
      expect(
        await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth),
      ).toBe(true);

      // Toggle to English and verify 0 horizontal overflow & persistence
      await page.locator("#lang-toggle").click();
      await expect(page.locator("#screen-title")).toHaveText("Encrypt locally, share by link.");
      await expect(page.locator("#lang-toggle")).toHaveText("日本語");
      expect(
        await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth),
      ).toBe(true);

      // Toggle back to Japanese and clear localStorage for next viewport check
      await page.locator("#lang-toggle").click();
      await expect(page.locator("#screen-title")).toHaveText("鍵をかけて、リンクで渡す。");
      await page.evaluate(() => localStorage.clear());

      expect(
        await page.evaluate(
          () => (window as unknown as { __cspViolations: string[] }).__cspViolations,
        ),
      ).toEqual([]);
    }
  });

  test("spec: en-US locale auto-renders English on first paint and /policy supports JA/EN toggle without CSP violations", async ({
    browser,
    baseURL,
  }) => {
    if (!baseURL) throw new Error("baseURL missing");
    const enContext = await browser.newContext({ locale: "en-US", baseURL });
    try {
      const enPage = await enContext.newPage();
      await enPage.addInitScript(() => {
        const seen: string[] = [];
        Object.defineProperty(window, "__cspViolations", { value: seen });
        document.addEventListener("securitypolicyviolation", (event) =>
          seen.push(`${event.violatedDirective} ${event.blockedURI}`),
        );
      });
      await enPage.setViewportSize({ width: 375, height: 812 });
      await enPage.goto("/");
      await expect(enPage.locator("#screen-title")).toHaveText("Encrypt locally, share by link.");
      await expect(enPage.locator("#lang-toggle")).toHaveText("日本語");
      expect(await enPage.evaluate(() => localStorage.length)).toBe(0);
      expect(
        await enPage.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth),
      ).toBe(true);

      // Persist switch to Japanese across reload
      await enPage.locator("#lang-toggle").click();
      await expect(enPage.locator("#screen-title")).toHaveText("鍵をかけて、リンクで渡す。");
      await enPage.reload();
      await expect(enPage.locator("#screen-title")).toHaveText("鍵をかけて、リンクで渡す。");

      // Policy page follows saved language & supports one-tap JA/EN toggle
      await enPage.goto("/policy");
      await expect(enPage.locator("#policy-ja")).toBeVisible();
      await enPage.locator("#policy-lang-toggle").click();
      await expect(enPage.locator("#policy-en")).toBeVisible();
      expect(
        await enPage.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth),
      ).toBe(true);
      expect(
        await enPage.evaluate(
          () => (window as unknown as { __cspViolations: string[] }).__cspViolations,
        ),
      ).toEqual([]);
    } finally {
      await enContext.close();
    }
  });
});
