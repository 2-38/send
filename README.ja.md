# send

[日本語](README.ja.md) | [English](README.md)

**認証情報や大容量ファイルを、端末で暗号化してリンクで渡す。** アカウント登録は不要です。

- `.env` や API キー・パスワードなどをチャットへ直貼りせず、パスワード管理ツールへ毎回登録する手間もなく、**1回閲覧＋別経路の合言葉**で素早く安全に受け渡しできます。
- 従来の無料ファイル転送のようにサーバーへ平文を預けず、機密書類や最大 **10 GB** のファイルを端末側 AES-256-GCM で暗号化して渡せます。
- AI エージェントはローカル CLI / stdio MCP で暗号化して**承認待ち（未公開・404）**として準備し、ユーザーがブラウザで内容とハッシュを確認して**パスキーで署名承認**して初めて共有リンクを発行できます。

公開版を **[send.2-38.com](https://send.2-38.com)** で運用しています（Web UI は日本語 / English ワンタップ切替対応）。
独立した第三者による暗号とセキュリティの監査は未実施です。

## 主な機能（v2）
- **大容量・テキスト対応**：ファイル 1 個を最大 10 GB（10,000,000,000 bytes）、文章を最大 100 MB まで端末暗号化送信（100 MB 超のファイル受信は PC 版 Chrome/Edge のディスク分割保存。Safari/Firefox/iPhone 等は 100 MB 以下のみ）。
- **1回閲覧で自動消滅（Burn after read）**：1人目の復号完了と同時に原子的 404 ＋ R2 永久ゼロバイト fence。誤った合言葉入力では消費されません。
- **別経路の合言葉（パスコード）**：端末内で PBKDF2-SHA256（600,000 回）＋ `#fragment` ルート鍵を HKDF-SHA256 合成。リンク単体が漏れても復号不能。
- **エージェント準備 → ユーザーパスキー署名承認**：WebAuthn ES256 パスキー（メール不要）で暗号文ダイジェストと設定に署名して発行。受信側ブラウザ／CLI／MCP でもクライアント側 Web Crypto で署名を独立検証。
- **URL バーからの鍵自動消去**：リンクを開いた直後に `history.replaceState` で `#fragment` の鍵を URL バーから自動消去。
- **配信 JS の GitHub 公式マニフェスト毎回照合（Fail-Closed）**：CLI / ローカル MCP は本番利用のたびに配信ファイル実バイト列を GitHub Release（`build-<sha12>`）の `build-manifest.json` と突き合わせ、1 バイトでも異なれば即停止します。
- **ゼロ依存 CLI・ローカル stdio MCP・リモート MCP（SEP-2640）・`/SKILL.md` 配布**。

[セキュリティと限界（URL フラグメント鍵監査・脅威モデル比較表を含む）](docs/security.md) および [利用条件とプライバシー](https://send.2-38.com/policy.html) を確認してください。

## AI エージェント・CLI からの利用

### 1. リモート MCP / Skill 配布（read-only・平文非対応）
- Skill: `https://send.2-38.com/SKILL.md`
- Discovery: `https://send.2-38.com/.well-known/mcp.json`
- Build Manifest: `https://send.2-38.com/.well-known/build-manifest.json`
- Streamable HTTP MCP: `https://send.2-38.com/mcp`（SEP-2640 `skills/list`・`skills/get` 対応）

```sh
# Claude Code
claude mcp add --transport http --scope user send https://send.2-38.com/mcp
# Codex
codex mcp add send --url https://send.2-38.com/mcp
# Gemini CLI
gemini mcp add --scope user --transport http send https://send.2-38.com/mcp
```

### 2. ローカル stdio MCP（端末側暗号化・パスキー承認・安全受信・GitHub 検証）

```sh
claude mcp add --scope user send-local -- npx -y -p github:kandotrun/send send-mcp
```

提供ツール：`prepare_send`（常に `pending_approval` 作成）、`check_send_status`、`cancel_send`、`inspect_send`（未消費でのメタデータ＋パスキー署名検証）、`receive_send`（パストラバーサル防止＋安全保存）、`verify_deployment`。

### 3. ゼロ依存 CLI（Node.js 22.23+ / 24.22+）

```sh
# 本番配信アセットが GitHub 公式ビルドと完全一致するか確認（Fail-Closed）
node bin/send.mjs verify

# エージェント準備 → ブラウザでパスキー署名承認 → 共有リンク発行
node bin/send.mjs --file secret.pdf --approve --burn --ttl 1h

# パイプ入力＋1回閲覧＋合言葉（環境変数経由でシェル履歴漏洩を防止）
SEND_PASSPHRASE='separate-channel-code' \
  cat .env | node bin/send.mjs --burn --ttl 1h --passphrase-env SEND_PASSPHRASE

# 受信前の安全確認（1回閲覧を消費しない）
printf '%s\n' "$SHARE_URL" | node bin/send.mjs inspect --url-stdin

# 復号・署名検証・安全保存
SEND_URL="$SHARE_URL" SEND_PASSPHRASE='separate-channel-code' \
  node bin/send.mjs get --url-env SEND_URL --passphrase-env SEND_PASSPHRASE --out ./received/
```

## ローカルで動かす

Node.js 24.22 以降の 24 系を推奨します（22.23+ / 26.12+ も可）。Cloudflare アカウントはローカル動作には不要です。

```sh
npm ci
npm run dev
```

`http://127.0.0.1:8799`（パスキー試験時は `SEND_APP_HOST=localhost npm run dev` で `http://localhost:8799`）を開きます。

## 検証

```sh
npm run types
npm run check
npx playwright install chromium
npm run test:e2e
npm run deploy:dry
npm audit --audit-level=moderate
```

## 実装と運用
- [製品・API・暗号プロトコルの仕様](docs/spec.md)
- [セキュリティとプライバシー（脅威モデル比較・限界）](docs/security.md)
- [開発・検証・運用手順](docs/agent-setup.md)
- [AI エージェント向け Skill](skills/send/SKILL.md)
- [リポジトリルール](AGENTS.md)

## ライセンス

send は [MIT ライセンス](LICENSE) で公開しています。一部のアイコンは Lucide と Feather のものです。詳しくは [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) をご覧ください。

## Feedback / 要望・不具合報告

不具合報告や機能要望は、人間・AI エージェントのどちらからでも統一窓口へ送れます（個人情報や API キーなどの秘密情報は含めないでください）。

- 仕様・Web 案内: https://kan.2-38.com/feedback
- AI エージェント向けスキル: https://kan.2-38.com/SKILL.md
- 公開 MCP: `https://kan.2-38.com/mcp`（`get_feedback_challenge` → `submit_feedback`、`project: "kandotrun/send"`）
