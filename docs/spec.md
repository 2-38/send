# send v2 仕様（v1 後方互換）

## 製品の範囲
1件につきファイル1個（10,000,000,000 bytes＝10 GBまで）、または文章（100,000,000 bytes＝100 MBまで）。アカウント登録は不要。期限は1時間・24時間（既定）・7日。

v2 では v1 の即時匿名転送・既存 v1 リンクの復号と管理失効を完全に維持しつつ、以下を追加する：
- **1回閲覧で自動消滅（Burn after read）**：1人目の正当な受信者が全チャンクを読み切った瞬間に原子的に失効し、2回目以降は 404 ＋ R2 物理削除＆永久ゼロバイト fence。
- **別経路の合言葉（パスコード）**：PBKDF2-SHA256（既定 600,000 回）＋ `#fragment` ルート鍵を HKDF-SHA256 で合成。合言葉はサーバーに送らない。誤入力しても 1回閲覧リンクを消費しない。
- **エージェント準備 → ユーザーパスキー署名承認フロー（Pending → Passkey Sign → Issued）**：CLI／ローカル MCP が暗号化して `pending_approval`（第三者には 404）でアップロードし、ユーザーがブラウザで内容と暗号文ハッシュを確認して WebAuthn ES256 パスキーで署名して初めて共有リンクを有効化（`ready`）する。ブラウザ単体でのパスキー署名付き送信にも対応。
- **ゼロ依存 CLI・ローカル stdio MCP・リモート read-only MCP（SEP-2640）・`/SKILL.md` 配布**。
- **配信アセットの GitHub 公式ビルドマニフェスト毎回照合（Fail-Closed）**。

100 MB超のファイル受信は PC版 Chrome/Edge の File System Access API へ 4 MiB ずつ認証・復号して書き込み、全体確認後だけ close して確定する。失敗・キャンセルは abort する。100 MB以下と文章は Blob 方式。ファイルを自動表示・実行しない。

## 暗号とリンク
Web Crypto で 32 bytes のルート鍵・閲覧秘密・管理秘密（v2 承認時はさらに独立した 32 bytes の承認秘密）、16 bytes の ID を毎送信生成。canonical base64url（パディングなし）。ID 22文字、秘密・SHA-256 ダイジェスト 43文字。

- **v1（後方互換）**：
  - `HKDF-SHA256(ikm=rootKey, salt=utf8(id), info="send/v1/manifest" | "send/v1/chunk")` → AES-256-GCM 鍵。
  - AAD: `send/v1/<id>/manifest`、`send/v1/<id>/chunk/<index>`。
- **v2**：
  - 合言葉なし：`HKDF-SHA256(ikm=rootKey, salt=utf8(id), info="send/v2/manifest" | "send/v2/chunk")`。
  - 合言葉あり：ランダム 16 bytes の `passphraseSalt` を生成し、`passKey = PBKDF2-SHA256(utf8(passphrase), salt=utf8("send/v2/passphrase/<id>/") || passphraseSalt, iterations=600000, 256bit)` を導出、`ikm = rootKey || passKey` から `HKDF-SHA256(..., info="send/v2/manifest+passphrase" | "send/v2/chunk+passphrase")` を導出。
  - AAD: `send/v2/<id>/manifest/<burn01>/<pass01>`、`send/v2/<id>/chunk/<index>/<burn01>/<pass01>`。`burnAfterRead` や `hasPassphrase` の改ざんを暗号学的に検知する。
  - 暗号文整合性：`manifestSha256 = SHA-256(encryptedManifestBytes)`、`chunksRootSha256 = SHA-256(chunkSha256[0] + "\n" + ...)`。

### フラグメント専用リンクと URL バー自動消去
- 閲覧リンク：`<origin>/#r=<id>.<readToken>.<key>`
- 管理リンク：`<origin>/#m=<id>.<manageToken>`
- 承認リンク：`<origin>/#a=<id>.<approvalToken>.<key>[.<readToken>]`

fragment を query や pathname に移さない。復号鍵・合言葉はサーバーへ一切送らない。ブラウザでリンクを開いた直後に秘密をメモリへ取り込み、`history.replaceState` で URL バーを `#r` / `#m` / `#a`（秘密なし）へ即時置換する。

## パスキー署名承認（WebAuthn ES256）
- メールアドレス不要。登録時にランダム 32 bytes の `userHandle` と表示ラベル（`send-XXXXXXXX` 等）のみを使用。`pubKeyCredParams: [{ alg: -7 }]`（ES256 / P-256）、`residentKey: "required"`、`userVerification: "required"`、`attestation: "none"`。
- 承認時の WebAuthn `challenge` は、以下の正規化 JSON ペイロードの SHA-256（base64url）に厳格バインドする：
  `{ v: 2, action: "send-approve", id, manifestSha256, chunksRootSha256, chunkCount, cipherBytes, ttlSeconds, burnAfterRead, hasPassphrase, expiresAt, approvalNonce }`
- サーバーは登録済み公開鍵 SPKI で ES256 署名・origin・rpIdHash・UP/UV フラグ・単調増加 signCount を検証し、通過時のみ guarded SQL で `state = 'ready'` へ遷移し、`PasskeySignatureEvidence` を保存する。
- 受信側（ブラウザ・CLI・ローカル MCP）はサーバーを信用せず、クライアント側の Web Crypto で `PasskeySignatureEvidence` と `manifestSha256` / `chunksRootSha256` を独立検証して結果と鍵フィンガープリントを表示する。

## API（`/api/*` は同一オリジンのみ）
すべて JSON エラー `{error: string}`。`read` は Bearer `readToken`、`manage` は Bearer `manageToken`、`approve` は Bearer `approvalToken`。
- `GET /api/health`: `{ok:true,uploadsEnabled:boolean,maxPlainBytes:number}`。
- `POST /api/passkeys/register/options` / `POST /api/passkeys/register/verify`: パスキー登録（Origin 必須・レート制限あり）。
- `POST /api/transfers`: v1（7フィールド）または v2（`version: 2`, `burnAfterRead`, `passphraseSalt`, `passphraseIterations`, `requireApproval`, `approvalTokenHash`, `approvalTtlSeconds`）を作成。201。
- `PUT /api/transfers/:id/chunks/:index`: manage、Origin 必須、`application/octet-stream`、正確な暗号文長。各チャンクの SHA-256 も記録。201。
- `POST /api/transfers/:id/complete`: manage、Origin 必須、`{}`。全チャンク確認後に `chunksRootSha256` を確定。`requireApproval=true` なら `pending_approval`（未公開・read は 404）、それ以外は `ready`。
- `GET /api/transfers/:id`: read、`ready` かつ未 claim のみ。**1回閲覧でもこの段階では burn しない**（メタデータ確認・誤合言葉リトライ安全）。未認証・未承認・期限切れ・失効・burn 済みは一律 404。
- `POST /api/transfers/:id/claim`: read、Origin 必須、1回閲覧転送に対して原子的に 1 回だけ `claimToken`（`X-Send-Claim`）を発行。2回目・競合は 404。
- `GET /api/transfers/:id/chunks/:index`: read（1回閲覧は `X-Send-Claim` 必須）。1回閲覧の最終チャンク配信時に原子的に `revoked` へ遷移し、R2 を永久ゼロバイト fence 化する。
- `GET /api/transfers/:id/approval` / `GET /api/transfers/:id/approval/chunks/:index`: approve、承認待ち内容の復号確認・テキストプレビュー用。
- `POST /api/transfers/:id/approval/options` / `POST /api/transfers/:id/approval/verify`: approve、Origin 必須、パスキー署名で `ready` へ遷移。
- `POST /api/transfers/:id/approval/reject`: approve、Origin 必須、即座に `revoked` ＆ R2 永久ゼロバイト fence 化＋予約解放。
- `GET /api/transfers/:id/manage` / `DELETE /api/transfers/:id`: 状態確認・手動失効。

## 公開 MCP・Skill・ビルドマニフェスト配布
- `GET /SKILL.md`: `skills/send/SKILL.md` とバイト一致する Markdown を配信。
- `GET /.well-known/mcp.json`: リモート MCP・ローカル stdio MCP・SEP-2640 Skill の Discovery JSON。
- `GET /.well-known/build-manifest.json`: ビルド時に決定的に生成された全静的ファイル＋`/SKILL.md` の SHA-256 とコミット SHA。
- `POST /mcp`: stateless Streamable HTTP JSON-RPC 2.0 の read-only MCP（`get_service_info`, `get_protocol_spec`, `verify_passkey_signature`, `resources/read` `skill://send/SKILL.md`, SEP-2640 `skills/list` / `skills/get`）。平文・復号鍵は一切受け付けない。CORS 許可なし、`Sec-Fetch-Site: cross-site` 拒否。

## Backend safety
D1/R2 は send 専用。R2 公開アクセス禁止。AES 鍵・平文・合言葉・生 capability・生 IP は DB に保存しない。Origin/Host 固定、CORS 許可なし、404 enumeration resistance、`Cache-Control: no-store, no-transform`、`Referrer-Policy: no-referrer`、`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Strict-Transport-Security`、厳格 CSP（`script-src 'self'; require-trusted-types-for 'script'`）。作成枠は guarded SQL で原子的に制限（IP ごと 10 分 5 件・全体 UTC 日 100 件・総予約容量 100 GB）。未確定 writing lease・1回閲覧完了・承認拒否チャンクは永久ゼロバイト fence で保護する。
