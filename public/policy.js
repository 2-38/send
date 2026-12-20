const STORAGE_KEY = "send_lang";

function detectLang() {
  try {
    const saved = window.localStorage.getItem(STORAGE_KEY);
    if (saved === "ja" || saved === "en") return saved;
  } catch {
    /* ignore */
  }
  const nav = typeof navigator !== "undefined" ? navigator.language : "";
  if (!nav) return "ja";
  return nav.toLowerCase().startsWith("ja") ? "ja" : "en";
}

function apply(lang, save) {
  if (save) {
    try {
      window.localStorage.setItem(STORAGE_KEY, lang);
    } catch {
      /* ignore */
    }
  }
  document.documentElement.lang = lang;
  const ja = document.getElementById("policy-ja");
  const en = document.getElementById("policy-en");
  const back = document.getElementById("policy-back");
  const toggle = document.getElementById("policy-lang-toggle");
  if (ja) ja.hidden = lang !== "ja";
  if (en) en.hidden = lang !== "en";
  if (back) back.textContent = lang === "ja" ? "← send. に戻る" : "← Back to send.";
  if (toggle) toggle.textContent = lang === "ja" ? "English" : "日本語";
}

let current = detectLang();
apply(current, false);
document.getElementById("policy-lang-toggle")?.addEventListener("click", () => {
  current = current === "ja" ? "en" : "ja";
  apply(current, true);
});
