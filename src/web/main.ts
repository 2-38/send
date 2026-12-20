import { buildReadUrl } from "../client/links.ts";
import {
  isPasskeySupported,
  type RegisteredPasskey,
  registerPasskey,
  signAndApproveTransfer,
} from "../client/passkey.ts";
import {
  createTransfer,
  decryptApprovalManifest,
  getApproval,
  getManagement,
  type InspectedTransfer,
  inspectTransfer,
  openTransfer,
  parseApprovalLink,
  parseManageLink,
  parseReadLink,
  prepareApprovalTransfer,
  previewApprovalText,
  rejectApproval,
  revokeTransfer,
} from "../client/transfer.ts";
import type {
  ApprovalLink,
  ApprovalRecord,
  CreatedTransfer,
  ManageLink,
  ManageRecord,
  OpenedTransfer,
  PasskeyVerificationResult,
  Progress,
  TransferInput,
} from "../shared/protocol.ts";
import { failureDetail } from "./failure.ts";
import { applyStaticI18n, COPY, detectInitialLang, type Lang, persistLang } from "./i18n.ts";
import {
  formatExpiry,
  formatSize,
  parseTtl,
  resolveFiles,
  safeDownloadName,
  validateFiles,
  validateText,
} from "./presentation.ts";
import {
  LARGE_FILE_GUIDE,
  needsNativeSave,
  saveFailureCode,
  saveFailureDetail,
  saveLargeFile,
  supportsNativeSave,
} from "./save.ts";
import "./style.css";

function element<T = HTMLElement>(id: string): T {
  const node = document.getElementById(id);
  if (!node) throw new Error("Missing application control");
  return node as T;
}

const langToggleButton = element<HTMLButtonElement>("lang-toggle");
const main = element("main-content");
const fieldset = element<HTMLFieldSetElement>("send-fieldset");
const sendForm = element<HTMLFormElement>("send-form");
const fileInput = element<HTMLInputElement>("file-input");
const textInput = element<HTMLTextAreaElement>("text-input");
const ttlSelect = element<HTMLSelectElement>("expiry");
const burnCheckbox = element<HTMLInputElement>("burn-after-read");
const usePassphraseCheckbox = element<HTMLInputElement>("use-passphrase");
const passphraseInput = element<HTMLInputElement>("passphrase-input");
const usePasskeyCheckbox = element<HTMLInputElement>("use-passkey");
const registerPasskeyButton = element<HTMLButtonElement>("register-passkey");
const sendButton = element<HTMLButtonElement>("send-button");
const dropzone = element("dropzone");
const fileTab = element<HTMLButtonElement>("file-tab");
const textTab = element<HTMLButtonElement>("text-tab");
const status = element("status");
const progress = element<HTMLProgressElement>("operation-progress");
const cancelButton = element<HTMLButtonElement>("cancel-button");
const readLinkInput = element<HTMLInputElement>("read-link");
const manageLinkInput = element<HTMLInputElement>("manage-link");
const receiveButton = element<HTMLButtonElement>("receiver-download");
const receiverCodeInput = element<HTMLInputElement>("receiver-passphrase");
const unlockPassphraseButton = element<HTMLButtonElement>("unlock-passphrase");
const revokeCreatedButton = element<HTMLButtonElement>("revoke-created");
const revokeManagedButton = element<HTMLButtonElement>("revoke-button");
const approvalPassphraseInput = element<HTMLInputElement>("approval-passphrase");
const approvalUnlockButton = element<HTMLButtonElement>("approval-unlock");
const approvalPreviewButton = element<HTMLButtonElement>("approval-preview-button");
const approvalRegisterButton = element<HTMLButtonElement>("approval-register-passkey");
const approvalSignButton = element<HTMLButtonElement>("approval-sign-button");
const approvalRejectButton = element<HTMLButtonElement>("approval-reject-button");
const approvalReadLinkInput = element<HTMLInputElement>("approval-read-link");

const viewNames = ["sender", "created", "receiver", "approval", "management", "invalid"] as const;
type View = (typeof viewNames)[number];
type StatusState = "pending" | "success" | "error" | "cancelled";

let lang: Lang = detectInitialLang();
let view: View = "sender";
let mode: "file" | "text" = "file";
let selectedFile: File | null = null;
let busy = false;
let uploadsEnabled: boolean | null = null;
let controller: AbortController | null = null;
let routeVersion = 0;
let created: CreatedTransfer | null = null;
let createdRevoked = false;
let managementLink: ManageLink | null = null;
let managementRecord: ManageRecord | null = null;
let readLinkCurrent: import("../shared/protocol.ts").ReadLink | null = null;
let inspected: InspectedTransfer | null = null;
let opened: OpenedTransfer | null = null;
let approvalLink: ApprovalLink | null = null;
let approvalRecord: ApprovalRecord | null = null;
let approvalSettled = false;
let sessionPasskey: RegisteredPasskey | null = null;
let textBlob: Blob | null = null;
let textValue = "";
let dragDepth = 0;
const objectUrls = new Set<string>();

function setStatus(state: StatusState, title: string, detail = "", cancellable = false): void {
  status.hidden = false;
  status.dataset.state = state;
  element("status-title").textContent = title;
  element("status-detail").textContent = detail;
  element("status-detail").hidden = !detail;
  cancelButton.hidden = state !== "pending" || !cancellable;
  cancelButton.disabled = false;
  progress.hidden = state !== "pending";
  if (state === "pending") progress.removeAttribute("value");
  element("status-indicator").textContent =
    state === "success" ? "✓" : state === "error" ? "!" : "";
}

function setView(next: View): void {
  view = next;
  for (const name of viewNames) element(`${name}-view`).hidden = name !== next;
  element("service-notice").hidden = next !== "sender" || uploadsEnabled !== false;
  main.dataset.view = next;
  element("screen-title").textContent = COPY[lang].headings[next];
}

function applyLanguage(next: Lang, save = false): void {
  lang = next;
  if (save) persistLang(next);
  applyStaticI18n(next);
  element("screen-title").textContent = COPY[next].headings[view];
  if (uploadsEnabled === false) {
    element("service-notice").textContent = COPY[next].serviceStopped;
  }
  if (!textInput.value) {
    element("text-size").textContent = COPY[next].textSizeDefault;
  }
  if (opened) {
    element("receive-button-label").textContent = textBlob
      ? COPY[next].receiveButtonTextOpened
      : opened.manifest.kind === "text"
        ? COPY[next].receiveButtonText
        : needsNativeSave(opened.manifest)
          ? COPY[next].receiveButtonStream
          : COPY[next].receiveButtonFile;
  }
  if (managementRecord) {
    renderManagement(managementRecord);
  }
}

function refreshControls(): void {
  fieldset.disabled = busy;
  sendForm.setAttribute("aria-busy", String(busy));
  sendButton.disabled = busy || uploadsEnabled === false;
  for (const button of document.querySelectorAll<HTMLButtonElement>(
    "#created-view button, #receiver-view button, #approval-view button, #management-view button, #invalid-view button",
  ))
    button.disabled = busy;
  receiveButton.disabled =
    busy ||
    !opened ||
    opened.expiresAt <= Date.now() ||
    textBlob !== null ||
    (needsNativeSave(opened.manifest) && !supportsNativeSave(window.showSaveFilePicker));
  unlockPassphraseButton.disabled = busy || !inspected || opened !== null;
  revokeCreatedButton.disabled = busy || !created || createdRevoked;
  revokeManagedButton.disabled =
    busy ||
    !managementRecord ||
    managementRecord.state === "revoked" ||
    managementRecord.expiresAt <= Date.now();
  approvalSignButton.disabled = busy || !approvalRecord || approvalSettled;
  approvalRejectButton.disabled = busy || !approvalRecord || approvalSettled;
}

function startOperation(title: string, detail: string, cancellable = true): AbortController {
  const active = new AbortController();
  controller = active;
  busy = true;
  refreshControls();
  setStatus("pending", title, detail, cancellable);
  return active;
}

function endOperation(active: AbortController): void {
  if (controller !== active) return;
  controller = null;
  busy = false;
  refreshControls();
}

function onProgress(update: Progress): void {
  if (!busy || !controller || controller.signal.aborted) return;
  const titles: Record<Progress["stage"], string> = {
    encrypting: "この端末で暗号化しています",
    uploading: "暗号化した内容を送信しています",
    downloading: "受け取り、復号しています",
  };
  element("status-title").textContent = titles[update.stage];
  const fraction = update.total > 0 ? Math.max(0, Math.min(1, update.done / update.total)) : 0;
  progress.value = Math.round(fraction * 100);
  element("status-detail").textContent =
    `${Math.round(fraction * 100)}% · この画面を開いたままお待ちください。`;
}

function inputError(message: string | null): void {
  const node = element("input-error");
  node.textContent = message ?? "";
  node.hidden = message === null;
  fileInput.setAttribute("aria-invalid", String(message !== null && mode === "file"));
  textInput.setAttribute("aria-invalid", String(message !== null && mode === "text"));
}

function setMode(next: "file" | "text", focus = false): void {
  if (busy) return;
  mode = next;
  for (const [tab, name] of [
    [fileTab, "file"],
    [textTab, "text"],
  ] as const) {
    tab.setAttribute("aria-selected", String(name === next));
    tab.tabIndex = name === next ? 0 : -1;
  }
  element("file-panel").hidden = next !== "file";
  element("text-panel").hidden = next !== "text";
  inputError(null);
  if (focus) (next === "file" ? fileTab : textTab).focus();
}

function showSenderGuide(file: File | null): void {
  element("sender-browser-guide").hidden =
    !file || !needsNativeSave({ kind: "file", size: file.size });
}

function acceptFiles(list: FileList | File[] | null | undefined): void {
  if (busy || view !== "sender") return;
  setMode("file");
  const files = Array.from(list ?? []);
  const selection = resolveFiles(files);
  fileInput.value = "";
  inputError(selection.error);
  selectedFile = selection.file;
  element("selected-name").textContent = selectedFile?.name ?? "";
  element("selected-size").textContent = selectedFile ? formatSize(selectedFile.size) : "";
  element("file-selection").hidden = selectedFile === null;
  element("file-pick").textContent = "ファイルを選ぶ";
  showSenderGuide(selectedFile);
}

function clearFile(): void {
  if (busy) return;
  selectedFile = null;
  fileInput.value = "";
  element("selected-name").textContent = "";
  element("selected-size").textContent = "";
  element("file-selection").hidden = true;
  showSenderGuide(null);
  inputError(null);
  element("file-pick").focus();
}

function setExpiry(id: string, timestamp: number): void {
  const node = element<HTMLTimeElement>(id);
  node.textContent = formatExpiry(timestamp);
  if (Number.isFinite(timestamp) && !Number.isNaN(new Date(timestamp).getTime())) {
    node.dateTime = new Date(timestamp).toISOString();
  }
}

function renderCreatedBadges(result: CreatedTransfer): void {
  const container = element("created-badges");
  container.replaceChildren();
  const pills: Array<{ text: string; verified?: boolean }> = [];
  if (result.burnAfterRead) pills.push({ text: "1回閲覧で自動消滅" });
  if (result.hasPassphrase) pills.push({ text: "合言葉あり（別経路で共有）" });
  if (result.signature) {
    pills.push({
      text: `パスキー署名済み · ${result.signature.label} (${result.signature.keyFingerprint})`,
      verified: true,
    });
  }
  for (const pill of pills) {
    const span = document.createElement("span");
    span.className = pill.verified ? "meta-pill is-verified" : "meta-pill";
    span.textContent = pill.text;
    container.appendChild(span);
  }
  container.hidden = pills.length === 0;
}

function renderSignatureBanner(verification: PasskeyVerificationResult): void {
  const banner = element("receiver-signature");
  const title = element("receiver-signature-title");
  const detail = element("receiver-signature-detail");
  banner.classList.remove("is-verified", "is-invalid");
  if (!verification.signed) {
    banner.hidden = true;
    return;
  }
  banner.hidden = false;
  if (verification.verified) {
    banner.classList.add("is-verified");
    title.textContent = COPY[lang].sigVerifiedTitle;
    const when = verification.signedAt ? formatExpiry(verification.signedAt) : "";
    detail.textContent = `${verification.label ?? "passkey"} · ${verification.keyFingerprint ?? ""} · ${when}`;
  } else {
    banner.classList.add("is-invalid");
    title.textContent = COPY[lang].sigInvalidTitle;
    detail.textContent = COPY[lang].sigInvalidDetail;
  }
}

async function handleRegisterPasskey(statusTargetId?: string): Promise<void> {
  if (busy) return;
  if (!isPasskeySupported()) {
    setStatus(
      "error",
      "パスキーを利用できません。",
      "HTTPS または localhost の対応ブラウザーでお試しください。",
    );
    return;
  }
  const active = startOperation(
    "パスキーを登録しています",
    "端末の認証プロンプトで承認してください（メール不要）。",
    false,
  );
  try {
    const registered = await registerPasskey();
    sessionPasskey = registered;
    const summary = `登録済み: ${registered.label} (${registered.keyFingerprint})`;
    element("passkey-status").textContent = summary;
    if (statusTargetId) {
      const target = document.getElementById(statusTargetId);
      if (target) target.textContent = summary;
    }
    setStatus("success", "パスキーを登録しました。", summary);
  } catch (error) {
    setStatus(
      "error",
      "パスキーを登録できませんでした。",
      error instanceof Error ? error.message : "もう一度お試しください。",
    );
  } finally {
    endOperation(active);
  }
}

async function send(): Promise<void> {
  if (busy || uploadsEnabled === false) return;
  let input: TransferInput;
  if (mode === "file") {
    const error = validateFiles(selectedFile ? [selectedFile] : []);
    inputError(error);
    if (error || !selectedFile) return;
    input = {
      blob: selectedFile,
      kind: "file",
      name: selectedFile.name,
      mime: selectedFile.type || "application/octet-stream",
    };
  } else {
    const error = validateText(textInput.value);
    inputError(error);
    if (error) return;
    input = {
      blob: new Blob([textInput.value], { type: "text/plain;charset=utf-8" }),
      kind: "text",
      name: "文章.txt",
      mime: "text/plain;charset=utf-8",
    };
  }
  let ttl: ReturnType<typeof parseTtl>;
  try {
    ttl = parseTtl(ttlSelect.value);
  } catch {
    inputError("有効期限を選び直してください。");
    return;
  }
  const burnAfterRead = burnCheckbox.checked;
  const passphrase = usePassphraseCheckbox.checked ? passphraseInput.value : undefined;
  if (usePassphraseCheckbox.checked && (!passphrase || passphrase.length === 0)) {
    inputError("合言葉を入力するか、チェックを外してください。");
    return;
  }
  const signWithPasskey = usePasskeyCheckbox.checked;
  if (signWithPasskey && !isPasskeySupported()) {
    inputError("この環境ではパスキー署名を利用できません。");
    return;
  }

  const version = routeVersion;
  const active = startOperation(
    "この端末で暗号化しています",
    "この画面を開いたままお待ちください。",
  );
  try {
    let result: CreatedTransfer;
    if (signWithPasskey) {
      const prepared = await prepareApprovalTransfer(input, ttl, {
        signal: active.signal,
        onProgress,
        burnAfterRead,
        passphrase,
      });
      if (version !== routeVersion || active.signal.aborted) {
        await revokeTransfer(parseManageLink(prepared.manageUrl)).catch(() => undefined);
        if (version === routeVersion)
          setStatus("cancelled", "送信を中止しました。", "共有リンクは発行していません。");
        return;
      }
      setStatus(
        "pending",
        "パスキーで署名しています",
        "端末の認証プロンプトで承認すると共有リンクが発行されます。",
        false,
      );
      const parsedApproval = parseApprovalLink(prepared.approvalUrl);
      const approval = await getApproval(parsedApproval, active.signal);
      let approved: Awaited<ReturnType<typeof signAndApproveTransfer>>;
      try {
        approved = await signAndApproveTransfer(parsedApproval, approval);
      } catch (signError) {
        await rejectApproval(parsedApproval).catch(() => undefined);
        throw signError;
      }
      result = {
        id: prepared.id,
        readUrl: prepared.readUrl,
        manageUrl: prepared.manageUrl,
        expiresAt: approved.expiresAt,
        burnAfterRead,
        hasPassphrase: Boolean(passphrase),
        signature: approved.signature,
      };
    } else {
      result = await createTransfer(input, ttl, {
        signal: active.signal,
        onProgress,
        burnAfterRead,
        passphrase,
      });
    }

    if (version !== routeVersion || active.signal.aborted) {
      try {
        await revokeTransfer(parseManageLink(result.manageUrl));
      } catch {
        /* Expiry remains the fallback. */
      }
      if (version === routeVersion)
        setStatus("cancelled", "送信を中止しました。", "共有リンクは発行していません。");
      return;
    }
    created = result;
    createdRevoked = false;
    readLinkInput.value = result.readUrl;
    manageLinkInput.value = result.manageUrl;
    renderCreatedBadges(result);
    setExpiry("created-expiry", result.expiresAt);
    setView("created");
    setStatus(
      "success",
      "送信が完了しました。",
      result.hasPassphrase
        ? "共有リンクと合言葉を、必ず別の経路で伝えてください。"
        : "共有リンクと管理リンクを、それぞれ保管してください。",
    );
    element("created-title").focus();
  } catch (error) {
    if (version !== routeVersion) return;
    if (active.signal.aborted) {
      setStatus(
        "cancelled",
        "送信を中止しました。",
        "共有リンクは発行していません。途中の送信データは取り消しを試み、残った場合も期限で受け取れなくなります。",
      );
    } else {
      const detail =
        signWithPasskey && error instanceof Error && error.message.includes("パスキー")
          ? error.message
          : failureDetail(error, "send");
      setStatus("error", "送信できませんでした。", detail);
    }
  } finally {
    endOperation(active);
  }
}

function saveBlob(blob: Blob, name: string): void {
  const url = URL.createObjectURL(blob);
  objectUrls.add(url);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = safeDownloadName(name);
  anchor.rel = "noopener noreferrer";
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => {
    URL.revokeObjectURL(url);
    objectUrls.delete(url);
  }, 60_000);
}

function presentOpenedTransfer(transfer: OpenedTransfer): void {
  opened = transfer;
  element("receiver-passphrase-panel").hidden = true;
  element("received-file-card").hidden = false;
  element("receive-name").textContent = transfer.manifest.name;
  element("receive-size").textContent =
    `${transfer.manifest.kind === "text" ? "文章" : "ファイル"} · ${formatSize(transfer.manifest.size)}`;
  setExpiry("receive-expiry", transfer.expiresAt);
  element("receiver-browser-guide").hidden = !needsNativeSave(transfer.manifest);
  element("receive-button-label").textContent =
    transfer.manifest.kind === "text"
      ? "文章を開く"
      : needsNativeSave(transfer.manifest)
        ? "保存先を選んで受け取る"
        : "ファイルを保存する";
  if (needsNativeSave(transfer.manifest) && !supportsNativeSave(window.showSaveFilePicker)) {
    setStatus("error", "このブラウザーでは受け取れません。", LARGE_FILE_GUIDE);
  } else {
    setStatus(
      "success",
      "受け取る準備ができました。",
      transfer.burnAfterRead
        ? "1回閲覧リンクです。受け取りボタンを押して復号が完了すると消滅します。"
        : "内容は、受け取りボタンを押すまでダウンロードしません。",
    );
  }
  refreshControls();
}

async function unlockReceiverPassphrase(): Promise<void> {
  if (busy || !inspected || opened) return;
  const passphrase = receiverCodeInput.value;
  if (!passphrase) {
    setStatus("error", "合言葉を入力してください。", "合言葉はサーバーに送信されません。");
    return;
  }
  const version = routeVersion;
  const active = startOperation(
    "合言葉で復号鍵を計算しています",
    "端末内で検証します。合言葉を間違えてもリンクは消費されません。",
    false,
  );
  try {
    const transfer = readLinkCurrent
      ? await openTransfer(readLinkCurrent, {
          inspected,
          passphrase,
          signal: active.signal,
        })
      : await inspected.decrypt(passphrase, active.signal);
    if (version !== routeVersion) return;
    receiverCodeInput.value = "";
    presentOpenedTransfer(transfer);
  } catch {
    if (version !== routeVersion) return;
    setStatus(
      "error",
      "合言葉が正しくありません。",
      "リンクはまだ消費されていません。正しい合言葉を確認してもう一度お試しください。",
    );
  } finally {
    endOperation(active);
  }
}

async function receive(): Promise<void> {
  const transfer = opened;
  if (busy || !transfer || textBlob) return;
  if (transfer.expiresAt <= Date.now()) {
    setStatus(
      "error",
      "有効期限が過ぎています。",
      "送り主に、新しいリンクを作ってもらってください。",
    );
    refreshControls();
    return;
  }
  const version = routeVersion;
  const active = startOperation(
    "受け取り、復号しています",
    needsNativeSave(transfer.manifest)
      ? "保存先を選んでください。保存先の空き容量と権限を確認してください。"
      : "すべての内容を確認してから保存します。",
  );
  try {
    if (needsNativeSave(transfer.manifest)) {
      await saveLargeFile(transfer, window.showSaveFilePicker?.bind(window), {
        signal: active.signal,
        onProgress: onProgress,
        isCurrent: () => version === routeVersion,
      });
      if (version !== routeVersion || active.signal.aborted) return;
      setStatus("success", "ファイルを保存しました。", "選んだ保存先を確認してください。");
      return;
    }
    const blob = await transfer.download({ signal: active.signal, onProgress: onProgress });
    if (version !== routeVersion || active.signal.aborted) return;
    if (transfer.manifest.kind === "text") {
      const value = await blob.text();
      if (version !== routeVersion || active.signal.aborted) return;
      textBlob = blob;
      textValue = value;
      element("received-text").textContent = value;
      element("received-text-panel").hidden = false;
      element("receive-button-label").textContent = "文章を開きました";
      setStatus(
        "success",
        "文章を受け取りました。",
        transfer.burnAfterRead
          ? "1回閲覧リンクのため、サーバー側のデータは消滅しました。必要ならコピーまたは保存してください。"
          : "必要なら、コピーまたはファイルとして保存できます。",
      );
      element("received-text").focus();
    } else {
      saveBlob(blob, transfer.manifest.name);
      setStatus(
        "success",
        "ファイルを復号しました。",
        transfer.burnAfterRead
          ? "1回閲覧リンクのため、サーバー側のデータは消滅しました。"
          : "ブラウザーのダウンロード先を確認してください。",
      );
    }
  } catch (error) {
    if (version !== routeVersion) return;
    const saveDetail = saveFailureDetail(error);
    const cancelled = active.signal.aborted || saveFailureCode(error) === "cancelled";
    setStatus(
      cancelled ? "cancelled" : "error",
      cancelled ? "受け取りを中止しました。" : "受け取れませんでした。",
      saveDetail ??
        (active.signal.aborted
          ? "もう一度ボタンを押すと、はじめから受け取れます。"
          : failureDetail(error, "receive")),
    );
  } finally {
    if (version === routeVersion && active.signal.aborted && status.dataset.state === "pending") {
      setStatus(
        "cancelled",
        "受け取りを中止しました。",
        "もう一度ボタンを押すと、はじめから受け取れます。",
      );
    }
    endOperation(active);
  }
}

async function copy(value: string, label: string, input?: HTMLInputElement): Promise<void> {
  if (busy || !value) return;
  const version = routeVersion;
  try {
    await navigator.clipboard.writeText(value);
    if (version === routeVersion) setStatus("success", `${label}をコピーしました。`);
  } catch {
    if (version !== routeVersion) return;
    if (input) {
      input.focus();
      input.select();
    } else element("received-text").focus();
    setStatus(
      "error",
      "自動でコピーできませんでした。",
      "内容を選択して、ブラウザーのコピー操作を使ってください。",
    );
  }
}

function renderManagement(record: ManageRecord): void {
  managementRecord = record;
  const [state, label] =
    record.expiresAt <= Date.now()
      ? ["expired", COPY[lang].stateExpired]
      : record.state === "ready"
        ? ["ready", COPY[lang].stateReady]
        : record.state === "pending_approval"
          ? ["uploading", COPY[lang].statePendingApproval]
          : record.state === "revoked"
            ? ["revoked", COPY[lang].stateRevoked]
            : ["uploading", COPY[lang].stateUploading];
  element("management-state").textContent = label;
  element("management-state").dataset.state = state;
  element("management-chunks").textContent = `${record.uploadedChunks} / ${record.chunkCount} 完了`;
  setExpiry("management-expiry", record.expiresAt);
  refreshControls();
}

async function revoke(fromCreated: boolean): Promise<void> {
  if (busy) return;
  let link: ManageLink;
  try {
    if (fromCreated) {
      if (!created || createdRevoked) return;
      link = parseManageLink(created.manageUrl);
    } else {
      if (!managementLink || managementRecord?.state === "revoked") return;
      link = managementLink;
    }
  } catch {
    setStatus("error", "取り消せませんでした。", "管理リンク全体を確認してください。");
    return;
  }
  if (!window.confirm("この共有リンクを取り消しますか？\n相手が保存したコピーは取り消せません。"))
    return;
  const version = routeVersion;
  const active = startOperation(
    "リンクを取り消しています",
    "すでに保存されたコピーは取り消せません。",
    false,
  );
  try {
    await revokeTransfer(link);
    if (version !== routeVersion) return;
    if (fromCreated) createdRevoked = true;
    else if (managementRecord) renderManagement({ ...managementRecord, state: "revoked" });
    setStatus(
      "success",
      "リンクを取り消しました。",
      "新たな受け取りはできません。すでに保存されたコピーや開始済みの配信は残る場合があります。",
    );
    try {
      const record = await getManagement(link);
      if (version !== routeVersion) return;
      if (!fromCreated) renderManagement(record);
      if (record.state !== "revoked")
        setStatus(
          "error",
          "取り消しの状態を確認できません。",
          "管理リンクで状態を確認し直してください。",
        );
    } catch {
      if (version === routeVersion)
        setStatus(
          "success",
          "取り消しを受け付けました。",
          "状態の再確認はできませんでした。期限切れの場合も受け取りはできません。",
        );
    }
  } catch (error) {
    if (version === routeVersion)
      setStatus("error", "取り消せませんでした。", failureDetail(error, "manage"));
  } finally {
    endOperation(active);
  }
}

async function renderApprovalDetails(
  link: ApprovalLink,
  record: ApprovalRecord,
  passphrase?: string,
): Promise<void> {
  element("approval-burn").textContent = record.burnAfterRead ? "有効（1回で自動消滅）" : "無効";
  element("approval-passphrase-flag").textContent =
    record.passphraseSalt !== null ? "あり（別経路の合言葉）" : "なし";
  setExpiry("approval-expiry", record.expiresAt);
  setExpiry("approval-deadline", record.approvalExpiresAt);
  element("approval-manifest-sha").textContent = record.manifestSha256;
  element("approval-chunks-sha").textContent = record.chunksRootSha256;

  if (record.passphraseSalt !== null && !passphrase) {
    element("approval-passphrase-panel").hidden = false;
    element("approval-name").textContent = "（合言葉で暗号化されています）";
    element("approval-size").textContent =
      `${record.chunkCount} チャンク · 暗号サイズ ${formatSize(record.cipherBytes)}`;
    element("approval-preview-wrap").hidden = true;
    return;
  }

  const manifest = await decryptApprovalManifest(link, record, passphrase);
  element("approval-passphrase-panel").hidden = record.passphraseSalt === null;
  element("approval-name").textContent = manifest.name;
  element("approval-size").textContent =
    `${manifest.kind === "text" ? "文章" : "ファイル"} · ${formatSize(manifest.size)} (${manifest.chunkCount} チャンク)`;
  element("approval-preview-wrap").hidden = !(
    manifest.kind === "text" &&
    manifest.size <= 1_048_576 &&
    manifest.chunkCount === 1
  );
}

async function handleApprovalSign(): Promise<void> {
  if (busy || !approvalLink || !approvalRecord || approvalSettled) return;
  const active = startOperation(
    "パスキーで署名しています",
    "端末のパスキー認証を完了すると共有リンクが有効化されます。",
    false,
  );
  try {
    const approved = await signAndApproveTransfer(approvalLink, approvalRecord);
    approvalSettled = true;
    element("approval-controls").hidden = true;
    element("approval-issued-panel").hidden = false;
    element("approval-signature-detail").textContent =
      `${approved.signature.label} · ${approved.signature.keyFingerprint} · ${formatExpiry(approved.signature.signedAt)}`;
    if (approvalLink.readToken) {
      const shareUrl = buildReadUrl(window.location.origin, {
        id: approvalLink.id,
        readToken: approvalLink.readToken,
        key: approvalLink.key,
      });
      approvalReadLinkInput.value = shareUrl;
      element("approval-read-link-wrap").hidden = false;
    } else {
      element("approval-read-link-wrap").hidden = true;
    }
    setStatus(
      "success",
      "承認して共有リンクを発行しました。",
      "エージェント側または上の欄から共有リンクを確認できます。",
    );
  } catch (error) {
    setStatus(
      "error",
      "署名承認できませんでした。",
      error instanceof Error ? error.message : "もう一度お試しください。",
    );
  } finally {
    endOperation(active);
  }
}

async function handleApprovalReject(): Promise<void> {
  if (busy || !approvalLink || !approvalRecord || approvalSettled) return;
  const active = startOperation(
    "承認を拒否し、データを削除しています",
    "暗号文を即時無効化・削除します。",
    false,
  );
  try {
    await rejectApproval(approvalLink);
    approvalSettled = true;
    element("approval-controls").hidden = true;
    setStatus(
      "success",
      "承認を拒否し、即時削除しました。",
      "共有リンクは発行されず、暗号データは永久に無効化されました。",
    );
  } catch (error) {
    setStatus("error", "拒否処理に失敗しました。", failureDetail(error, "manage"));
  } finally {
    endOperation(active);
  }
}

function showInvalid(detail: string): void {
  setView("invalid");
  element("invalid-description").textContent = detail;
  setStatus("error", "このリンクは開けません。", detail);
  element("invalid-title").focus();
}

function clearPrivateState(): void {
  readLinkCurrent = null;
  inspected = null;
  opened = null;
  managementLink = null;
  managementRecord = null;
  approvalLink = null;
  approvalRecord = null;
  approvalSettled = false;
  created = null;
  createdRevoked = false;
  textBlob = null;
  textValue = "";
  readLinkInput.value = "";
  manageLinkInput.value = "";
  approvalReadLinkInput.value = "";
  passphraseInput.value = "";
  receiverCodeInput.value = "";
  approvalPassphraseInput.value = "";
  element("received-text").textContent = "";
  element("receive-name").textContent = "";
  element("received-text-panel").hidden = true;
  element("receiver-browser-guide").hidden = true;
  element("receiver-signature").hidden = true;
  element("receiver-burn-notice").hidden = true;
  element("receiver-passphrase-panel").hidden = true;
  element("received-file-card").hidden = false;
  element("created-badges").hidden = true;
  element("approval-passphrase-panel").hidden = true;
  element("approval-preview-wrap").hidden = true;
  element("approval-preview-text").textContent = "";
  element("approval-preview-text").hidden = true;
  element("approval-controls").hidden = false;
  element("approval-issued-panel").hidden = true;
  for (const url of objectUrls) URL.revokeObjectURL(url);
  objectUrls.clear();
}

function reset(): void {
  if (busy) return;
  if (
    created &&
    !window.confirm("リンクを保管しましたか？\n新しく送ると、この画面のリンクは再表示できません。")
  )
    return;
  routeVersion += 1;
  clearPrivateState();
  selectedFile = null;
  sendForm.reset();
  element("passphrase-panel").hidden = true;
  element("passkey-panel").hidden = true;
  element("file-selection").hidden = true;
  element("selected-name").textContent = "";
  element("selected-size").textContent = "";
  showSenderGuide(null);
  element("text-size").textContent = "文章は100 MBまで。この端末で暗号化します。";
  window.history.replaceState(null, "", window.location.pathname);
  setMode("file");
  setView("sender");
  status.hidden = true;
  delete status.dataset.state;
  refreshControls();
  fileTab.focus();
}

function scrubFragment(marker: "#r" | "#m" | "#a"): void {
  // 秘密鍵・トークンをメモリへ取り込んだ直後にURLバー・履歴から消去し、スクショ・画面共有・履歴同期での漏洩を軽減する。
  try {
    window.history.replaceState(null, "", `${window.location.pathname}${marker}`);
  } catch {
    /* ignore in restricted history contexts */
  }
}

async function route(): Promise<void> {
  const version = ++routeVersion;
  controller?.abort();
  controller = null;
  busy = false;
  clearPrivateState();
  status.hidden = true;
  delete status.dataset.state;
  const hash = window.location.hash;
  if (!hash) {
    setView("sender");
    refreshControls();
    return;
  }
  if (hash === "#r" || hash === "#m" || hash === "#a") {
    showInvalid(COPY[lang].scrubbedReload);
    refreshControls();
    return;
  }
  if (hash.startsWith("#r=")) {
    try {
      const link = parseReadLink(window.location.href);
      readLinkCurrent = link;
      scrubFragment("#r");
      setView("receiver");
      const active = startOperation(
        "お届けものを確認しています",
        "メタデータと署名を、この端末で確認します。",
      );
      try {
        const info = await inspectTransfer(link, { signal: active.signal });
        if (version !== routeVersion || active.signal.aborted) return;
        inspected = info;
        renderSignatureBanner(info.signatureVerification);
        element("receiver-burn-notice").hidden = !info.burnAfterRead;
        setExpiry("receive-expiry", info.expiresAt);
        if (info.hasPassphrase) {
          element("received-file-card").hidden = true;
          element("receiver-passphrase-panel").hidden = false;
          setStatus(
            "success",
            "合言葉で保護されています。",
            "別経路で受け取った合言葉を入力して内容を確認してください。",
          );
          receiverCodeInput.focus();
        } else {
          const transfer = await info.decrypt(undefined, active.signal);
          if (version !== routeVersion || active.signal.aborted) return;
          presentOpenedTransfer(transfer);
        }
      } catch (error) {
        if (version === routeVersion)
          showInvalid(
            active.signal.aborted
              ? "確認を中止しました。リンクを開き直すと、もう一度確認できます。"
              : failureDetail(error, "receive"),
          );
      } finally {
        if (version === routeVersion && active.signal.aborted && status.dataset.state === "pending")
          showInvalid("確認を中止しました。リンクを開き直すと、もう一度確認できます。");
        endOperation(active);
      }
    } catch {
      if (version === routeVersion)
        showInvalid(
          "共有リンクが不完全です。送った相手に、リンク全体を送り直してもらってください。",
        );
    }
  } else if (hash.startsWith("#a=")) {
    try {
      const link = parseApprovalLink(window.location.href);
      scrubFragment("#a");
      approvalLink = link;
      setView("approval");
      const active = startOperation(
        "承認待ちデータを確認しています",
        "暗号文ハッシュとファイル情報を、この端末で復号確認します。",
        false,
      );
      try {
        const record = await getApproval(link, active.signal);
        if (version !== routeVersion) return;
        approvalRecord = record;
        await renderApprovalDetails(link, record);
        setStatus(
          "success",
          "内容を確認してください。",
          "問題なければ「パスキーで署名して共有リンクを発行」を押してください。",
        );
        element("approval-title").focus();
      } catch (error) {
        if (version === routeVersion) showInvalid(failureDetail(error, "manage"));
      } finally {
        endOperation(active);
      }
    } catch {
      if (version === routeVersion)
        showInvalid(
          "承認リンクが不完全です。エージェントが提示した承認リンク全体を確認してください。",
        );
    }
  } else if (hash.startsWith("#m=")) {
    try {
      const link = parseManageLink(window.location.href);
      scrubFragment("#m");
      managementLink = link;
      setView("management");
      const active = startOperation(
        "リンクの状態を確認しています",
        "管理リンクで、期限と取り消し状態を確認します。",
        false,
      );
      try {
        const record = await getManagement(link);
        if (version !== routeVersion) return;
        renderManagement(record);
        setStatus("success", "リンクの状態を確認しました。");
      } catch (error) {
        if (version === routeVersion) showInvalid(failureDetail(error, "manage"));
      } finally {
        endOperation(active);
      }
    } catch {
      if (version === routeVersion)
        showInvalid("管理リンクが不完全です。保管したリンク全体を確認してください。");
    }
  } else {
    showInvalid(
      "リンクの形式を確認できません。送った相手に、リンク全体を送り直してもらってください。",
    );
  }
  refreshControls();
}

async function checkService(): Promise<void> {
  try {
    const response = await fetch("/api/health", { cache: "no-store", credentials: "omit" });
    if (!response.ok) return;
    const health: unknown = await response.json();
    if (
      !health ||
      typeof health !== "object" ||
      !("uploadsEnabled" in health) ||
      typeof health.uploadsEnabled !== "boolean"
    )
      return;
    uploadsEnabled = health.uploadsEnabled;
    element("service-notice").textContent =
      "現在、新しい送信の受付を停止しています。既存の共有リンクからの受け取りは利用できます。";
    element("service-notice").hidden = view !== "sender" || uploadsEnabled;
    refreshControls();
  } catch {
    /* Optional readiness notice; the actual transfer request remains authoritative. */
  }
}

langToggleButton.addEventListener("click", () => {
  applyLanguage(lang === "ja" ? "en" : "ja", true);
});
fileTab.addEventListener("click", () => setMode("file"));
textTab.addEventListener("click", () => setMode("text"));
for (const tab of [fileTab, textTab])
  tab.addEventListener("keydown", (event) => {
    if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key) || busy) return;
    event.preventDefault();
    setMode(
      event.key === "Home"
        ? "file"
        : event.key === "End"
          ? "text"
          : mode === "file"
            ? "text"
            : "file",
      true,
    );
  });
element("file-pick").addEventListener("click", () => {
  if (!busy) fileInput.click();
});
fileInput.addEventListener("change", () => acceptFiles(fileInput.files));
element("file-clear").addEventListener("click", clearFile);
textInput.addEventListener("input", () => {
  inputError(null);
  element("text-size").textContent =
    `${formatSize(new TextEncoder().encode(textInput.value).byteLength)} / 100 MB`;
});
usePassphraseCheckbox.addEventListener("change", () => {
  element("passphrase-panel").hidden = !usePassphraseCheckbox.checked;
  if (!usePassphraseCheckbox.checked) passphraseInput.value = "";
  else passphraseInput.focus();
});
usePasskeyCheckbox.addEventListener("change", () => {
  element("passkey-panel").hidden = !usePasskeyCheckbox.checked;
  if (sessionPasskey) {
    element("passkey-status").textContent =
      `登録済み: ${sessionPasskey.label} (${sessionPasskey.keyFingerprint})`;
  }
});
registerPasskeyButton.addEventListener("click", () => {
  void handleRegisterPasskey("passkey-status");
});
approvalRegisterButton.addEventListener("click", () => {
  void handleRegisterPasskey();
});
approvalUnlockButton.addEventListener("click", async () => {
  if (busy || !approvalLink || !approvalRecord) return;
  try {
    await renderApprovalDetails(approvalLink, approvalRecord, approvalPassphraseInput.value);
    setStatus("success", "合言葉で内容を復号確認しました。");
  } catch {
    setStatus("error", "合言葉が一致しません。", "設定した合言葉を確認してください。");
  }
});
approvalPreviewButton.addEventListener("click", async () => {
  if (busy || !approvalLink || !approvalRecord) return;
  const active = startOperation("本文をローカルで復号しています", "", false);
  try {
    const text = await previewApprovalText(
      approvalLink,
      approvalRecord,
      approvalPassphraseInput.value || undefined,
      active.signal,
    );
    const pre = element("approval-preview-text");
    pre.textContent = text;
    pre.hidden = false;
    setStatus("success", "本文を復号しました。", "内容を確認してから署名承認してください。");
  } catch (error) {
    setStatus(
      "error",
      "プレビューできませんでした。",
      error instanceof Error ? error.message : failureDetail(error, "receive"),
    );
  } finally {
    endOperation(active);
  }
});
approvalSignButton.addEventListener("click", () => {
  void handleApprovalSign();
});
approvalRejectButton.addEventListener("click", () => {
  void handleApprovalReject();
});
element("copy-approval-read").addEventListener("click", () => {
  void copy(approvalReadLinkInput.value, "共有リンク", approvalReadLinkInput);
});

dropzone.addEventListener("dragenter", (event) => {
  event.preventDefault();
  if (busy || view !== "sender") return;
  dragDepth += 1;
  dropzone.classList.add("is-dragging");
});
dropzone.addEventListener("dragover", (event) => {
  event.preventDefault();
  if (event.dataTransfer) event.dataTransfer.dropEffect = busy ? "none" : "copy";
});
dropzone.addEventListener("dragleave", (event) => {
  event.preventDefault();
  dragDepth = Math.max(0, dragDepth - 1);
  if (dragDepth === 0) dropzone.classList.remove("is-dragging");
});
dropzone.addEventListener("drop", (event) => {
  event.preventDefault();
  dragDepth = 0;
  dropzone.classList.remove("is-dragging");
  acceptFiles(event.dataTransfer?.files);
});
window.addEventListener("dragover", (event) => event.preventDefault());
window.addEventListener("drop", (event) => event.preventDefault());
sendForm.addEventListener("submit", (event) => {
  event.preventDefault();
  void send();
});
cancelButton.addEventListener("click", () => {
  if (!controller || !busy) return;
  controller.abort();
  cancelButton.disabled = true;
  element("status-title").textContent = "中止しています";
  element("status-detail").textContent = "途中の処理を終了しています。少しお待ちください。";
});
element("copy-read").addEventListener("click", () => {
  void copy(readLinkInput.value, "共有リンク", readLinkInput);
});
element("copy-manage").addEventListener("click", () => {
  void copy(manageLinkInput.value, "管理リンク", manageLinkInput);
});
unlockPassphraseButton.addEventListener("click", () => {
  void unlockReceiverPassphrase();
});
receiverCodeInput.addEventListener("keydown", (event) => {
  if (event.key === "Enter") {
    event.preventDefault();
    void unlockReceiverPassphrase();
  }
});
receiveButton.addEventListener("click", () => {
  void receive();
});
element("copy-text").addEventListener("click", () => {
  void copy(textValue, "文章");
});
element("download-text").addEventListener("click", () => {
  if (!busy && textBlob && opened) saveBlob(textBlob, opened.manifest.name);
});
revokeCreatedButton.addEventListener("click", () => {
  void revoke(true);
});
revokeManagedButton.addEventListener("click", () => {
  void revoke(false);
});
element("new-send").addEventListener("click", reset);
for (const button of document.querySelectorAll<HTMLButtonElement>("[data-new-send]"))
  button.addEventListener("click", reset);
window.addEventListener("hashchange", () => {
  void route();
});
window.addEventListener("pagehide", () => {
  controller?.abort();
  clearPrivateState();
});
window.setInterval(() => {
  refreshControls();
  if (!busy && opened && opened.expiresAt <= Date.now() && view === "receiver" && !textBlob) {
    setStatus(
      "error",
      "有効期限が過ぎています。",
      "送り主に、新しいリンクを作ってもらってください。",
    );
  }
}, 1000);
applyLanguage(lang, false);
void route();
void checkService();
