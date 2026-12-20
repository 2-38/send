export type Lang = "ja" | "en";

const STORAGE_KEY = "send_lang";

export function detectInitialLang(): Lang {
  try {
    const saved = window.localStorage.getItem(STORAGE_KEY);
    if (saved === "ja" || saved === "en") return saved;
  } catch {
    /* ignore restricted storage */
  }
  const nav = typeof navigator !== "undefined" ? navigator.language : "";
  if (!nav) return "ja";
  return nav.toLowerCase().startsWith("ja") ? "ja" : "en";
}

export function persistLang(lang: Lang): void {
  try {
    window.localStorage.setItem(STORAGE_KEY, lang);
  } catch {
    /* ignore restricted storage */
  }
}

export const COPY = {
  ja: {
    docTitle: "send. — 鍵をかけて、リンクで渡す。",
    langButton: "English",
    langButtonAria: "Switch language to English",
    announce:
      "初期ベータ版です。登録不要で、1回閲覧・合言葉・パスキー署名承認、ファイル10 GB・文章100 MBまで対応。",
    sourceCode: "ソースコード",
    headings: {
      sender: "鍵をかけて、リンクで渡す。",
      created: "共有リンクの発行",
      receiver: "届いた内容の受け取り",
      approval: "送信内容の承認とパスキー署名",
      management: "リンクの管理",
      invalid: "開けないリンク",
    },
    screenDescription:
      "APIキーや機密書類、大容量ファイルをこの端末で暗号化。チャット直貼りや平文預けを避けて安全に渡せます。",
    fileTab: "ファイル",
    textTab: "文章",
    dropTitle: "ファイルをドロップ",
    dropOr: "または ",
    filePick: "ファイルを選ぶ",
    fileLimit: "1個・10 GBまで",
    fileClear: "取り除く",
    senderBrowserGuideStrong:
      "100 MBを超えるファイルの受け取りには、PC版ChromeまたはEdgeを使ってください。",
    senderBrowserGuideBody: "送る前に、相手のブラウザーと保存先の空き容量を確認してください。",
    textPlaceholder: "渡したい文章や認証情報を入力",
    textSizeDefault: "文章は100 MBまで。この端末で暗号化します。",
    expiryLabel: "有効期限",
    ttlHelp: "作成時から数えます。期限を過ぎると受け取れません。",
    ttl1h: "1時間",
    ttl24h: "24時間",
    ttl7d: "7日",
    burnTitle: "1回閲覧で自動消滅",
    burnDesc: "1人目が復号を完了すると、即座にリンクを無効化します。",
    passphraseTitle: "別経路の合言葉を追加",
    passphraseDesc: "合言葉はサーバーへ送りません。リンク単体では復号できなくなります。",
    passphrasePlaceholder: "別経路で伝える合言葉を入力",
    passkeyTitle: "パスキーで署名して発行",
    passkeyDesc: "受信者が端末側で送信元の署名と改ざんなしを検証できます。",
    registerPasskey: "パスキーを登録（メール不要）",
    passkeyStatusDefault: "登録済みのパスキーがあれば、送信時にそのまま署名できます。",
    sendButton: "暗号化して共有リンクをつくる",
    assurance1: "内容とファイル名は、この端末で暗号化します。",
    assurance2: "復号の鍵はサーバーに送りません（合言葉も端末内のみ）。",
    assurance3: "期限切れ・取り消し後は受け取れません（1回閲覧も自動消滅）。",
    beforeSendTitle: "送る前に",
    beforeSend1: "送信・受け取り中は、タブを開いたままお待ちください。",
    beforeSend2: "送信は共有期限、または作成から24時間の早い方までに完了する必要があります。",
    beforeSend3: "自動再試行・途中再開はできません。",
    beforeSend4: "1 GB = 1,000,000,000 bytes。",
    createdTitle: "共有リンクができました。",
    createdDesc:
      "共有リンクを、受け取る相手に送ってください。この画面を閉じると、リンクは再表示できません。",
    readLinkLabel: "共有リンク",
    readLinkBadge: "相手に送る",
    manageLinkLabel: "管理リンク（控え）",
    manageLinkBadge: "自分だけで保管",
    copy: "コピー",
    capabilityWarning:
      "共有リンクを知っている人は受け取れます。管理リンクは送らず、自分で保管してください。",
    manageLostNote: "管理リンクをなくすと、期限前の取り消しはできません。",
    expiryReceiptLabel: "受け取れる期限",
    newSend: "新しく送る",
    revokeCreated: "このリンクを取り消す",
    copiedCannotRevoke: "受け取った相手が保存したコピーは取り消せません。",
    receiveTitle: "暗号化された内容が届いています。",
    receiveDesc: "内容は、ボタンを押すまでダウンロードしません。",
    burnNoticeStrong: "1回閲覧で自動消滅",
    burnNoticeBody: "：受け取りを完了すると、このリンクは即座に使えなくなります。",
    receiverPassphraseLabel: "合言葉を入力して内容を確認",
    receiverPassphraseHint: "合言葉を間違えてもリンクは消費されません。",
    receiverPassphrasePlaceholder: "別経路で受け取った合言葉",
    unlockPassphrase: "解除する",
    safetyNote: "ウイルス検査は行っていません。信頼できる相手からのファイルだけ開いてください。",
    receiveButtonFile: "ファイルを保存する",
    receiveButtonStream: "保存先を選んで受け取る",
    receiveButtonText: "文章を開く",
    receiveButtonTextOpened: "文章を開きました",
    receivedTextHeading: "受け取った文章",
    copyText: "文章をコピー",
    downloadText: "文章を保存",
    sendOwnBack: "自分も送る →",
    approvalTitle: "送信内容の承認とパスキー署名",
    approvalDesc:
      "パスキーで署名するまで、この暗号化データは未公開（404）です。内容とハッシュを確認してから発行してください。",
    approvalPassphraseLabel: "合言葉を入力してファイル名・内容を復号確認（任意）",
    approvalPassphrasePlaceholder: "設定した合言葉",
    approvalUnlock: "復号確認",
    dtName: "名前",
    dtKindSize: "種別・サイズ",
    dtBurn: "1回閲覧",
    dtPassphrase: "合言葉",
    dtShareExpiry: "共有期限",
    dtApprovalDeadline: "承認期限",
    approvalPreviewButton: "本文をこの端末でプレビュー確認",
    approvalRegisterButton: "パスキー未登録の方：今すぐ登録（メール不要）",
    approvalSignButton: "パスキーで署名して共有リンクを発行",
    approvalRejectButton: "拒否して即時削除する",
    approvalIssuedTitle: "パスキーで署名し、共有リンクを発行しました。",
    approvalReadLinkLabel: "発行された共有リンク",
    backTop: "トップに戻る →",
    managementTitle: "リンクを管理する。",
    managementDesc: "この画面では、内容の閲覧はできません。",
    dtState: "状態",
    dtUpload: "アップロード",
    dtExpiry: "有効期限",
    managementWarning: "この管理リンクは、ほかの人に送らないでください。",
    revokeButton: "このリンクを取り消す",
    managementNote:
      "受け取った相手が保存したコピーは取り消せません。すでに開始した配信も止められない場合があります。",
    invalidTitle: "このリンクは開けません。",
    backTopButton: "トップに戻る",
    cancel: "キャンセル",
    underCard:
      "リンクを持つ人は、ほかの人に転送できます。機密性の高い内容は1回閲覧と別経路の合言葉を組み合わせてください。",
    securitySummary: "安全性と制約について",
    footerTagline: "大切なものは、必要なあいだだけ。",
    footerSkill: "AI向け SKILL.md",
    footerPolicy: "利用規約・プライバシー・通報",
    footerSource: "ソースコード ↗",
    // Dynamic status / dialog strings
    kindText: "文章",
    kindFile: "ファイル",
    burnOn: "有効（1回で自動消滅）",
    burnOff: "無効",
    passOn: "あり（別経路の合言葉）",
    passOff: "なし",
    sigVerifiedTitle: "パスキーで署名済み（改ざんなしを端末検証済み）",
    sigInvalidTitle: "パスキー署名の検証に失敗しました",
    sigInvalidDetail: "署名が一致しません。改ざんの可能性があるため開かないでください。",
    stateExpired: "期限切れ",
    stateReady: "受け取り可能",
    statePendingApproval: "パスキー承認待ち（未公開）",
    stateRevoked: "取り消し済み",
    stateUploading: "アップロード中",
    confirmRevoke: "この共有リンクを取り消しますか？\n相手が保存したコピーは取り消せません。",
    confirmReset: "リンクを保管しましたか？\n新しく送ると、この画面のリンクは再表示できません。",
    serviceStopped:
      "現在、新しい送信の受付を停止しています。既存の共有リンクからの受け取りは利用できます。",
    scrubbedReload:
      "セキュリティ保護のため、URLバーから復号鍵を自動消去しました。もう一度開く場合は、元のリンクを開き直してください。",
    copiedLabel: (label: string) => `${label}をコピーしました。`,
    copyFailedTitle: "自動でコピーできませんでした。",
    copyFailedDetail: "内容を選択して、ブラウザーのコピー操作を使ってください。",
  },
  en: {
    docTitle: "send. — Encrypt locally, share by link.",
    langButton: "日本語",
    langButtonAria: "日本語に切り替え",
    announce:
      "Early beta. No account needed — burn after read, passphrase, passkey approval, files up to 10 GB, text up to 100 MB.",
    sourceCode: "Source",
    headings: {
      sender: "Encrypt locally, share by link.",
      created: "Share link ready",
      receiver: "Receive encrypted content",
      approval: "Review & sign with passkey",
      management: "Manage transfer",
      invalid: "Link unavailable",
    },
    screenDescription:
      "Encrypt secrets, documents, or large files right on your device — no plaintext left on the server or pasted in chat.",
    fileTab: "File",
    textTab: "Text",
    dropTitle: "Drop a file here",
    dropOr: "or ",
    filePick: "choose a file",
    fileLimit: "1 file · up to 10 GB",
    fileClear: "Remove",
    senderBrowserGuideStrong: "Files over 100 MB require desktop Chrome or Edge to receive.",
    senderBrowserGuideBody: "Check the recipient's browser and free disk space before sending.",
    textPlaceholder: "Enter text or credentials to encrypt",
    textSizeDefault: "Up to 100 MB of text. Encrypted locally on this device.",
    expiryLabel: "Expires after",
    ttlHelp: "Starts at creation time. Unreadable once expired.",
    ttl1h: "1 hour",
    ttl24h: "24 hours",
    ttl7d: "7 days",
    burnTitle: "Burn after read",
    burnDesc: "Automatically destroys the link after the first recipient finishes decrypting.",
    passphraseTitle: "Add separate-channel passphrase",
    passphraseDesc:
      "Never sent to the server. The share link alone cannot decrypt without the passphrase.",
    passphrasePlaceholder: "Enter passphrase to share separately",
    passkeyTitle: "Sign & issue with passkey",
    passkeyDesc:
      "Lets recipients cryptographically verify sender authenticity and integrity locally.",
    registerPasskey: "Register passkey (no email)",
    passkeyStatusDefault: "If you already have a passkey here, you will sign right before issuing.",
    sendButton: "Encrypt & create share link",
    assurance1: "Content and filename are encrypted on this device.",
    assurance2: "Decryption keys and passphrases are never sent to the server.",
    assurance3: "Expired, burned, or revoked transfers can no longer be read.",
    beforeSendTitle: "Before sending",
    beforeSend1: "Keep this tab open while encrypting, uploading, or receiving.",
    beforeSend2:
      "Uploads must complete before the share expiry or 24 hours, whichever comes first.",
    beforeSend3: "Automatic retries and resumable transfers are not supported.",
    beforeSend4: "1 GB = 1,000,000,000 bytes.",
    createdTitle: "Your share link is ready.",
    createdDesc:
      "Send the share link to your recipient. Once you close this screen, the links cannot be shown again.",
    readLinkLabel: "Share link",
    readLinkBadge: "Send to recipient",
    manageLinkLabel: "Management link (receipt)",
    manageLinkBadge: "Keep private",
    copy: "Copy",
    capabilityWarning: "Anyone with the share link can receive. Keep the management link private.",
    manageLostNote: "If you lose the management link, you cannot revoke before expiry.",
    expiryReceiptLabel: "Available until",
    newSend: "Send another",
    revokeCreated: "Revoke this link",
    copiedCannotRevoke: "Copies already saved by recipients cannot be revoked.",
    receiveTitle: "Encrypted content has arrived.",
    receiveDesc: "Nothing is downloaded until you press the receive button.",
    burnNoticeStrong: "Burn after read",
    burnNoticeBody: ": Once decryption finishes, this link is immediately destroyed.",
    receiverPassphraseLabel: "Enter passphrase to unlock",
    receiverPassphraseHint: "A wrong passphrase will NOT consume this link.",
    receiverPassphrasePlaceholder: "Passphrase shared separately",
    unlockPassphrase: "Unlock",
    safetyNote: "No virus scanning is performed. Only open files from trusted senders.",
    receiveButtonFile: "Decrypt & save file",
    receiveButtonStream: "Choose destination & receive",
    receiveButtonText: "Decrypt & view text",
    receiveButtonTextOpened: "Text opened",
    receivedTextHeading: "Decrypted text",
    copyText: "Copy text",
    downloadText: "Save text",
    sendOwnBack: "Send something yourself →",
    approvalTitle: "Approve & sign with passkey",
    approvalDesc:
      "This encrypted upload is unpublished (404) until you sign with your passkey. Verify details and hashes first.",
    approvalPassphraseLabel: "Enter passphrase to preview filename/content locally (optional)",
    approvalPassphrasePlaceholder: "Passphrase",
    approvalUnlock: "Verify locally",
    dtName: "Name",
    dtKindSize: "Type & size",
    dtBurn: "Burn after read",
    dtPassphrase: "Passphrase",
    dtShareExpiry: "Share expiry",
    dtApprovalDeadline: "Approval deadline",
    approvalPreviewButton: "Decrypt & preview text locally",
    approvalRegisterButton: "No passkey yet? Register now (no email)",
    approvalSignButton: "Sign with passkey & issue link",
    approvalRejectButton: "Reject & delete immediately",
    approvalIssuedTitle: "Signed with passkey and issued.",
    approvalReadLinkLabel: "Issued share link",
    backTop: "Back to home →",
    managementTitle: "Manage link",
    managementDesc: "Decrypted content cannot be viewed from this page.",
    dtState: "Status",
    dtUpload: "Upload",
    dtExpiry: "Expires",
    managementWarning: "Do not share this management link with anyone else.",
    revokeButton: "Revoke this link",
    managementNote:
      "Already-saved copies cannot be revoked, and transfers already in flight may still complete.",
    invalidTitle: "This link cannot be opened.",
    backTopButton: "Back to home",
    cancel: "Cancel",
    underCard:
      "Anyone with the link can forward it. Combine burn-after-read and a separate-channel passphrase for sensitive data.",
    securitySummary: "Security & limitations",
    footerTagline: "Keep sensitive things only as long as needed.",
    footerSkill: "AI SKILL.md",
    footerPolicy: "Terms, Privacy & Abuse",
    footerSource: "Source ↗",
    kindText: "Text",
    kindFile: "File",
    burnOn: "Enabled (burns after 1 read)",
    burnOff: "Off",
    passOn: "Protected (separate passphrase)",
    passOff: "None",
    sigVerifiedTitle: "Signed with passkey (verified locally on your device)",
    sigInvalidTitle: "Passkey signature verification failed",
    sigInvalidDetail: "Signature mismatch detected. Do not trust or open this content.",
    stateExpired: "Expired",
    stateReady: "Ready to receive",
    statePendingApproval: "Pending passkey approval (unpublished)",
    stateRevoked: "Revoked",
    stateUploading: "Uploading",
    confirmRevoke: "Revoke this share link?\nCopies already saved by recipients cannot be revoked.",
    confirmReset:
      "Did you save your links?\nStarting a new transfer clears them and they cannot be shown again.",
    serviceStopped: "New uploads are currently paused. Existing share links can still be received.",
    scrubbedReload:
      "For your security, the decryption key was cleared from the address bar. Re-open the original share link to view it again.",
    copiedLabel: (label: string) => `Copied ${label}.`,
    copyFailedTitle: "Could not copy automatically.",
    copyFailedDetail: "Please select the text and copy manually.",
  },
} as const;

export function applyStaticI18n(lang: Lang): void {
  const t = COPY[lang];
  document.documentElement.lang = lang;
  document.title = t.docTitle;

  const setText = (selector: string, value: string) => {
    const node = document.querySelector(selector);
    if (node) node.textContent = value;
  };
  const setAttr = (selector: string, attr: string, value: string) => {
    const node = document.querySelector(selector);
    if (node) node.setAttribute(attr, value);
  };

  setText("#lang-toggle", t.langButton);
  setAttr("#lang-toggle", "aria-label", t.langButtonAria);
  setText("#announce-text", t.announce);
  setText("#header-source-label", t.sourceCode);
  setText("#screen-description", t.screenDescription);
  setText("#file-tab", t.fileTab);
  setText("#text-tab", t.textTab);
  setText(".drop-title", t.dropTitle);
  setText("#drop-or-text", t.dropOr);
  setText("#file-pick", t.filePick);
  setText("#file-limit-text", t.fileLimit);
  setText("#file-clear", t.fileClear);
  setText("#sender-browser-guide strong", t.senderBrowserGuideStrong);
  setText("#sender-browser-guide-body", t.senderBrowserGuideBody);
  setAttr("#text-input", "placeholder", t.textPlaceholder);
  setText("#expiry-label", t.expiryLabel);
  setText("#ttl-help", t.ttlHelp);
  setText('#expiry option[value="3600"]', t.ttl1h);
  setText('#expiry option[value="86400"]', t.ttl24h);
  setText('#expiry option[value="604800"]', t.ttl7d);
  setText("#burn-title", t.burnTitle);
  setText("#burn-desc", t.burnDesc);
  setText("#passphrase-title", t.passphraseTitle);
  setText("#passphrase-desc", t.passphraseDesc);
  setAttr("#passphrase-input", "placeholder", t.passphrasePlaceholder);
  setText("#passkey-title", t.passkeyTitle);
  setText("#passkey-desc", t.passkeyDesc);
  setText("#register-passkey", t.registerPasskey);
  setText("#send-button-label", t.sendButton);
  setText("#assurance-1", t.assurance1);
  setText("#assurance-2", t.assurance2);
  setText("#assurance-3", t.assurance3);
  setText(".before-send-title", t.beforeSendTitle);
  setText("#before-send-1", t.beforeSend1);
  setText("#before-send-2", t.beforeSend2);
  setText("#before-send-3", t.beforeSend3);
  setText("#before-send-4", t.beforeSend4);
  setText("#created-title", t.createdTitle);
  setText("#created-desc", t.createdDesc);
  setText("#read-link-label-text", t.readLinkLabel);
  setText("#read-link-badge", t.readLinkBadge);
  setText("#manage-link-label-text", t.manageLinkLabel);
  setText("#manage-link-badge", t.manageLinkBadge);
  setText("#copy-read", t.copy);
  setText("#copy-manage", t.copy);
  setText("#created-warning", t.capabilityWarning);
  setText("#created-lost-note", t.manageLostNote);
  setText("#created-expiry-label", t.expiryReceiptLabel);
  setText("#new-send", t.newSend);
  setText("#revoke-created", t.revokeCreated);
  setText("#created-copied-note", t.copiedCannotRevoke);
  setText("#receive-title", t.receiveTitle);
  setText("#receive-desc", t.receiveDesc);
  setText("#receiver-burn-strong", t.burnNoticeStrong);
  setText("#receiver-burn-body", t.burnNoticeBody);
  setText("#receiver-passphrase-label", t.receiverPassphraseLabel);
  setText("#receiver-passphrase-hint", t.receiverPassphraseHint);
  setAttr("#receiver-passphrase", "placeholder", t.receiverPassphrasePlaceholder);
  setText("#unlock-passphrase", t.unlockPassphrase);
  setText("#receive-expiry-label", t.expiryReceiptLabel);
  setText("#safety-note-text", t.safetyNote);
  setText("#received-text-heading", t.receivedTextHeading);
  setText("#copy-text", t.copyText);
  setText("#download-text", t.downloadText);
  setText("#receive-back-btn", t.sendOwnBack);
  setText("#approval-title", t.approvalTitle);
  setText("#approval-desc", t.approvalDesc);
  setText("#approval-passphrase-label", t.approvalPassphraseLabel);
  setAttr("#approval-passphrase", "placeholder", t.approvalPassphrasePlaceholder);
  setText("#approval-unlock", t.approvalUnlock);
  setText("#dt-approval-name", t.dtName);
  setText("#dt-approval-size", t.dtKindSize);
  setText("#dt-approval-burn", t.dtBurn);
  setText("#dt-approval-passphrase", t.dtPassphrase);
  setText("#dt-approval-expiry", t.dtShareExpiry);
  setText("#dt-approval-deadline", t.dtApprovalDeadline);
  setText("#approval-preview-button", t.approvalPreviewButton);
  setText("#approval-register-passkey", t.approvalRegisterButton);
  setText("#approval-sign-button", t.approvalSignButton);
  setText("#approval-reject-button", t.approvalRejectButton);
  setText("#approval-issued-title", t.approvalIssuedTitle);
  setText("#approval-read-label", t.approvalReadLinkLabel);
  setText("#approval-read-badge", t.readLinkBadge);
  setText("#copy-approval-read", t.copy);
  setText("#approval-back-btn", t.backTop);
  setText("#management-title", t.managementTitle);
  setText("#management-desc", t.managementDesc);
  setText("#dt-mgmt-state", t.dtState);
  setText("#dt-mgmt-upload", t.dtUpload);
  setText("#dt-mgmt-expiry", t.dtExpiry);
  setText("#management-warning", t.managementWarning);
  setText("#revoke-button", t.revokeButton);
  setText("#management-note", t.managementNote);
  setText("#management-back-btn", t.newSend);
  setText("#invalid-title", t.invalidTitle);
  setText("#invalid-back-btn", t.backTopButton);
  setText("#cancel-button", t.cancel);
  setText("#under-card-text", t.underCard);
  setText("#security-summary-text", t.securitySummary);
  setText("#footer-tagline", t.footerTagline);
  setText("#footer-skill", t.footerSkill);
  setText("#footer-policy", t.footerPolicy);
  setText("#footer-source", t.footerSource);
}
