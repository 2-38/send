# send

[English](README.md) | [日本語 (Japanese)](README.ja.md)

**Encrypt credentials, documents, or large files on your device and share them by link.** No account required.

- Share `.env` files, API keys, or one-off passwords without pasting plaintext in chat or registering throwaway items in a password manager — combine **burn-after-read** and a **separate-channel passphrase**.
- Transfer sensitive documents or large files up to **10 GB** with local AES-256-GCM encryption so the server never sees plaintext or filenames.
- Let AI agents encrypt and stage uploads in **`pending_approval` (404 to everyone)** via zero-dependency CLI / local stdio MCP, and only issue the share link once you review the contents and hashes in your browser and **sign with your passkey (WebAuthn ES256)**.

Live deployment: **[send.2-38.com](https://send.2-38.com)** (Bilingual Japanese / English UI).
No independent third-party security or cryptography audit has been performed.

## Key Features (v2)
- **Large files & text**: Up to 10 GB (10,000,000,000 bytes) per file, or 100 MB for text. Files over 100 MB stream-decrypt directly to disk on desktop Chrome/Edge (100 MB limit on Safari/Firefox/iPhone).
- **Burn after read**: Atomically invalidated (404) after the first recipient completes decryption, replacing R2 ciphertext with a permanent 0-byte fence. Wrong passphrases never burn the link.
- **Separate-channel passphrase**: Local PBKDF2-SHA256 (600,000 iterations) combined with the `#fragment` root key via HKDF-SHA256. Never sent to the server.
- **Agent prepare → User passkey approval**: Email-free WebAuthn ES256 passkeys bind the approval signature to `SHA-256(canonicalApprovalPayload)` including `manifestSha256` and `chunksRootSha256`. Recipients independently verify the signature locally with Web Crypto.
- **Automatic `#fragment` address-bar scrubbing**: Immediately replaces `#r=...` / `#a=...` / `#m=...` via `history.replaceState` after reading keys into memory.
- **Fail-closed GitHub build-manifest verification**: On every production call, the CLI and local MCP fetch `/.well-known/build-manifest.json`, cross-check it against the independent GitHub Release trust anchor (`build-<commit12>`), verify every served static asset byte-for-byte, audit HTML `<script>` tags, and verify strict CSP / Trusted Types — aborting immediately on any 1-byte mismatch.
- **Zero-dependency CLI, local stdio MCP, remote read-only MCP (SEP-2640), and `/SKILL.md`**.

See [Security & Threat Model Comparison](docs/security.md), [Protocol Spec](docs/spec.md), and [Terms & Privacy](https://send.2-38.com/policy.html).

## AI Agent & CLI Usage

### 1. Remote Read-Only MCP & Skill Discovery (Never accepts plaintext)
- Skill: `https://send.2-38.com/SKILL.md`
- Discovery: `https://send.2-38.com/.well-known/mcp.json`
- Build Manifest: `https://send.2-38.com/.well-known/build-manifest.json`
- Streamable HTTP MCP: `https://send.2-38.com/mcp` (supports SEP-2640 `skills/list` & `skills/get`)

```sh
# Claude Code
claude mcp add --transport http --scope user send https://send.2-38.com/mcp
# Codex
codex mcp add send --url https://send.2-38.com/mcp
# Gemini CLI
gemini mcp add --scope user --transport http send https://send.2-38.com/mcp
```

### 2. Local stdio MCP (Local encryption, passkey approval, safe receive, GitHub verify)

```sh
claude mcp add --scope user send-local -- npx -y -p github:kandotrun/send send-mcp
```

Tools: `prepare_send` (always stages `pending_approval`), `check_send_status`, `cancel_send`, `inspect_send` (non-burning metadata + local Web Crypto passkey signature verification), `receive_send` (strict path-traversal sanitization + no auto-execution), `verify_deployment`.

### 3. Zero-Dependency CLI (Node.js 22.23+ / 24.22+)

```sh
# Verify live production assets byte-for-byte against GitHub Release trust anchor (Fail-Closed)
node bin/send.mjs verify

# Stage encrypted upload -> approve with passkey in browser -> output share link
node bin/send.mjs --file secret.pdf --approve --burn --ttl 1h

# Pipe stdin with burn-after-read + passphrase via env var (avoids shell history / ps leaks)
SEND_PASSPHRASE='separate-channel-code' \
  cat .env | node bin/send.mjs --burn --ttl 1h --passphrase-env SEND_PASSPHRASE

# Inspect without burning
printf '%s\n' "$SHARE_URL" | node bin/send.mjs inspect --url-stdin

# Decrypt, verify passkey signature, and save safely
SEND_URL="$SHARE_URL" SEND_PASSPHRASE='separate-channel-code' \
  node bin/send.mjs get --url-env SEND_URL --passphrase-env SEND_PASSPHRASE --out ./received/
```

## Local Development & Verification

```sh
npm ci
npm run dev                     # http://127.0.0.1:8799 (or SEND_APP_HOST=localhost for WebAuthn)
npm run types
npm run check
npx playwright install chromium
npm run test:e2e
npm run deploy:dry
npm audit --audit-level=moderate
```

## Documentation
- [日本語 README](README.ja.md)
- [Specification (Japanese)](docs/spec.md)
- [Security, `#fragment` Audit & Limitations (Japanese)](docs/security.md)
- [Operations & Agent Setup (Japanese)](docs/agent-setup.md)
- [AI Agent Skill (`SKILL.md`)](skills/send/SKILL.md)

## License

send is available under the [MIT License](LICENSE). Some icons come from Lucide and Feather; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Feedback & Feature Requests

Both humans and AI agents can submit bug reports or feature requests through the unified intake (please do not include personal data, secrets, or credentials):

- Guide & API spec: https://kan.2-38.com/en/feedback
- Agent skill: https://kan.2-38.com/SKILL.md
- Public MCP: `https://kan.2-38.com/mcp` (`get_feedback_challenge` → `submit_feedback` with `project: "kandotrun/send"`)
