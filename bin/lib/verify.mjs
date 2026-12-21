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
  ["AMP", "&"],
  ["lt", "<"],
  ["LT", "<"],
  ["gt", ">"],
  ["GT", ">"],
  ["quot", '"'],
  ["QUOT", '"'],
  ["apos", "'"],
  ["colon", ":"],
  ["Tab", "\t"],
  ["NewLine", "\n"],
  ["sol", "/"],
  ["bsol", "\\"],
  ["nbsp", "\u00a0"],
  ["semi", ";"],
]);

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
  "codebase",
  "dynsrc",
  "lowsrc",
  "srcdoc",
  "to",
  "from",
  "by",
]);

const ALLOWED_SVG_TAGS = new Set([
  "svg",
  "g",
  "defs",
  "symbol",
  "clippath",
  "mask",
  "pattern",
  "lineargradient",
  "radialgradient",
  "stop",
  "path",
  "rect",
  "circle",
  "ellipse",
  "line",
  "polyline",
  "polygon",
]);

function isAsciiWhitespace(ch) {
  return ch === " " || ch === "\t" || ch === "\n" || ch === "\r" || ch === "\f";
}

function toAsciiLower(str) {
  let out = "";
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    out += code >= 0x41 && code <= 0x5a ? String.fromCharCode(code + 32) : str[i];
  }
  return out;
}

function findAsciiCaseInsensitive(haystack, needleLower, fromIndex) {
  const hLen = haystack.length;
  const nLen = needleLower.length;
  outer: for (let i = fromIndex; i <= hLen - nLen; i++) {
    for (let j = 0; j < nLen; j++) {
      let c = haystack.charCodeAt(i + j);
      if (c >= 0x41 && c <= 0x5a) c += 32;
      if (c !== needleLower.charCodeAt(j)) continue outer;
    }
    return i;
  }
  return -1;
}

function decodeHtmlEntities(input) {
  if (!input.includes("&")) return input;
  return input.replace(
    /&(?:#[xX]([0-9a-fA-F]+);?|#([0-9]+);?|([a-zA-Z]+);)/g,
    (match, hex, dec, named) => {
      if (hex !== undefined || dec !== undefined) {
        const cp = Number.parseInt(hex ?? dec, hex !== undefined ? 16 : 10);
        if (!Number.isFinite(cp) || cp <= 0 || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) {
          return "\uFFFD";
        }
        return String.fromCodePoint(cp);
      }
      if (named !== undefined) {
        return NAMED_HTML_ENTITIES.get(named) ?? match;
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
  return toAsciiLower(normalized.slice(0, 11)) === "javascript:";
}

const HTML_RAW_OR_RCDATA_TAGS = new Set(["script", "style", "textarea", "title", "noscript"]);

const UNSUPPORTED_RAW_TEXT_TAGS = new Set(["xmp", "noembed", "noframes", "plaintext", "listing"]);

const UNSUPPORTED_STRUCTURAL_TAGS = new Set([
  "frameset",
  "frame",
  "template",
  "object",
  "embed",
  "applet",
  "portal",
]);

const SELECT_ALLOWED_CHILD_TAGS = new Set(["option", "optgroup", "hr"]);

const HTML_VOID_TAGS = new Set([
  "area",
  "base",
  "br",
  "col",
  "embed",
  "hr",
  "img",
  "input",
  "link",
  "meta",
  "param",
  "source",
  "track",
  "wbr",
]);

const SVG_HTML_INTEGRATION_TAGS = new Set(["foreignobject", "desc", "title"]);

const MATHML_TEXT_INTEGRATION_TAGS = new Set(["mi", "mo", "mn", "ms", "mtext"]);

const FOREIGN_BREAKOUT_TAGS = new Set([
  "b",
  "big",
  "blockquote",
  "body",
  "br",
  "center",
  "code",
  "dd",
  "div",
  "dl",
  "dt",
  "em",
  "embed",
  "h1",
  "h2",
  "h3",
  "h4",
  "h5",
  "h6",
  "head",
  "hr",
  "i",
  "img",
  "li",
  "listing",
  "menu",
  "meta",
  "nobr",
  "ol",
  "p",
  "pre",
  "ruby",
  "s",
  "small",
  "span",
  "strong",
  "strike",
  "sub",
  "sup",
  "table",
  "tt",
  "u",
  "ul",
  "var",
]);

function isForeignBreakoutStartTag(tagName, attrs) {
  if (FOREIGN_BREAKOUT_TAGS.has(tagName)) return true;
  if (tagName === "font") {
    return attrs.some(
      (attr) => attr.name === "color" || attr.name === "face" || attr.name === "size",
    );
  }
  return false;
}

const HTML_P_CLOSING_TAGS = new Set([
  "address",
  "article",
  "aside",
  "blockquote",
  "details",
  "dialog",
  "div",
  "dl",
  "fieldset",
  "figcaption",
  "figure",
  "footer",
  "form",
  "h1",
  "h2",
  "h3",
  "h4",
  "h5",
  "h6",
  "header",
  "hgroup",
  "hr",
  "main",
  "menu",
  "nav",
  "ol",
  "p",
  "pre",
  "search",
  "section",
  "table",
  "ul",
]);

function scanHtmlElements(html, options = {}) {
  const { strictNoscriptInner = false } = options;
  const elements = [];
  const len = html.length;
  let i = 0;
  const nsStack = [];
  let inSelect = false;
  let unsupportedForeignReason = null;
  const noteUnsupportedForeign = (reason) => {
    if (!unsupportedForeignReason) unsupportedForeignReason = reason;
  };

  const currentNs = () => (nsStack.length > 0 ? nsStack[nsStack.length - 1].ns : "html");
  const isForeignNs = (ns) => ns === "svg" || ns === "math";

  while (i < len) {
    const lt = html.indexOf("<", i);
    if (lt === -1) break;
    i = lt;

    if (html.startsWith("<!--", i)) {
      if (strictNoscriptInner) {
        throw new Error("HTML audit failed: comments are not allowed inside <noscript>");
      }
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
      if (endStd === -1 && endBang === -1) {
        throw new Error("HTML audit failed: unterminated HTML comment detected");
      }
      if (endStd !== -1 && (endBang === -1 || endStd < endBang)) {
        i = endStd + 3;
      } else {
        i = endBang + 4;
      }
      continue;
    }

    const next = html[i + 1] ?? "";
    if (next === "/") {
      const nameStartCh = html[i + 2] ?? "";
      if (
        !((nameStartCh >= "a" && nameStartCh <= "z") || (nameStartCh >= "A" && nameStartCh <= "Z"))
      ) {
        throw new Error("HTML audit failed: malformed end tag detected");
      }
      let endNameEnd = i + 3;
      while (endNameEnd < len) {
        const ch = html[endNameEnd];
        if (isAsciiWhitespace(ch) || ch === "/" || ch === ">") break;
        endNameEnd++;
      }
      const endTagName = toAsciiLower(html.slice(i + 2, endNameEnd));
      let endPos = endNameEnd;
      while (endPos < len && isAsciiWhitespace(html[endPos])) endPos++;
      if (endPos >= len || html[endPos] !== ">") {
        throw new Error(`HTML audit failed: malformed end tag </${endTagName}>`);
      }

      if (inSelect) {
        if (endTagName === "select") {
          inSelect = false;
        } else if (!SELECT_ALLOWED_CHILD_TAGS.has(endTagName)) {
          throw new Error(
            `HTML audit failed: unsupported end tag </${endTagName}> inside <select>`,
          );
        }
      }

      const top = nsStack.length > 0 ? nsStack[nsStack.length - 1] : null;
      if (top) {
        if (isForeignNs(top.ns) && (endTagName === "br" || endTagName === "p")) {
          noteUnsupportedForeign(`unsupported foreign breakout end tag </${endTagName}>`);
          while (nsStack.length > 0 && isForeignNs(nsStack[nsStack.length - 1].ns)) {
            nsStack.pop();
          }
        } else if (top.ns === "html" && !top.integrationPoint) {
          for (let k = nsStack.length - 1; k >= 0; k--) {
            if (nsStack[k].ns !== "html" || nsStack[k].integrationPoint) break;
            if (nsStack[k].tag === endTagName) {
              nsStack.length = k;
              break;
            }
          }
        } else {
          let matchedIdx = -1;
          for (let k = nsStack.length - 1; k >= 0; k--) {
            if (nsStack[k].tag === endTagName) {
              matchedIdx = k;
              break;
            }
            if (nsStack[k].ns === "html" && !nsStack[k].integrationPoint) break;
          }
          if (matchedIdx !== -1) {
            if (matchedIdx < nsStack.length - 1) {
              noteUnsupportedForeign(
                `mismatched foreign closing tag </${endTagName}> while <${top.tag}> is open`,
              );
            }
            nsStack.length = matchedIdx;
          } else {
            noteUnsupportedForeign(`unmatched closing tag </${endTagName}> inside foreign content`);
          }
        }
      }
      i = endPos + 1;
      continue;
    }

    if (next === "!") {
      if (!strictNoscriptInner && toAsciiLower(html.slice(i, i + 9)) === "<!doctype") {
        let p = i + 9;
        const wsStart = p;
        while (p < len && isAsciiWhitespace(html[p])) p++;
        if (p > wsStart && toAsciiLower(html.slice(p, p + 4)) === "html") {
          p += 4;
          while (p < len && isAsciiWhitespace(html[p])) p++;
          if (p < len && html[p] === ">") {
            i = p + 1;
            continue;
          }
        }
      }
      throw new Error("HTML audit failed: unsupported HTML declaration detected");
    }

    if (next === "?") {
      throw new Error("HTML audit failed: unsupported HTML processing instruction detected");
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
    const tagName = toAsciiLower(html.slice(i + 1, nameEnd));
    i = nameEnd;

    const attrs = [];
    let closedTag = false;
    let selfClosing = false;
    while (i < len) {
      while (i < len && isAsciiWhitespace(html[i])) {
        i++;
      }
      if (i >= len) break;
      if (html[i] === ">") {
        closedTag = true;
        i++;
        break;
      }
      if (html[i] === "/") {
        if (html[i + 1] === ">") {
          selfClosing = true;
          closedTag = true;
          i += 2;
          break;
        }
        i++;
        continue;
      }

      const attrStart = i;
      if (i < len && html[i] === "=") {
        i++;
      }
      while (i < len) {
        const ch = html[i];
        if (isAsciiWhitespace(ch) || ch === "/" || ch === "=" || ch === ">") break;
        i++;
      }
      const attrName = toAsciiLower(html.slice(attrStart, i));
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

    if (!closedTag) {
      throw new Error(`HTML audit failed: unclosed <${tagName}> tag detected`);
    }

    if (UNSUPPORTED_STRUCTURAL_TAGS.has(tagName)) {
      throw new Error(`HTML audit failed: unsupported <${tagName}> element detected`);
    }

    if (inSelect && !SELECT_ALLOWED_CHILD_TAGS.has(tagName)) {
      throw new Error(`HTML audit failed: unsupported <${tagName}> inside <select>`);
    }

    if (isForeignNs(currentNs()) && isForeignBreakoutStartTag(tagName, attrs)) {
      noteUnsupportedForeign(`unsupported foreign breakout tag <${tagName}>`);
      while (nsStack.length > 0 && isForeignNs(nsStack[nsStack.length - 1].ns)) {
        nsStack.pop();
      }
    }
    const activeNs = currentNs();
    const inForeign =
      isForeignNs(activeNs) ||
      (activeNs === "math-text" && (tagName === "mglyph" || tagName === "malignmark"));

    if (!inForeign && tagName === "math") {
      noteUnsupportedForeign("unsupported foreign element <math>");
    }
    if (inForeign && activeNs === "svg") {
      if (SVG_HTML_INTEGRATION_TAGS.has(tagName)) {
        noteUnsupportedForeign(`unsupported SVG HTML integration point <${tagName}>`);
      } else if (!ALLOWED_SVG_TAGS.has(tagName)) {
        noteUnsupportedForeign(`unsupported SVG element <${tagName}>`);
      }
    }

    if (!inForeign && nsStack.length > 0 && HTML_P_CLOSING_TAGS.has(tagName)) {
      for (let k = nsStack.length - 1; k >= 0; k--) {
        if (nsStack[k].ns !== "html" || nsStack[k].integrationPoint) break;
        if (nsStack[k].tag === "p") {
          nsStack.length = k;
          break;
        }
      }
    }

    if (!inForeign && tagName === "select") {
      if (strictNoscriptInner) {
        throw new Error("HTML audit failed: unsupported <select> inside <noscript>");
      }
      inSelect = true;
    }

    let rawText = "";
    const unclosed = false;
    if (!inForeign && HTML_RAW_OR_RCDATA_TAGS.has(tagName)) {
      if (strictNoscriptInner) {
        throw new Error(`HTML audit failed: unsupported <${tagName}> inside <noscript>`);
      }
      const bodyStart = i;
      const closeNeedle = `</${tagName}`;
      let searchFrom = bodyStart;
      let closeIdx = -1;
      let closeTagEnd = -1;
      while (searchFrom < len) {
        const found = findAsciiCaseInsensitive(html, closeNeedle, searchFrom);
        if (found === -1) break;
        const afterName = found + closeNeedle.length;
        const boundary = html[afterName] ?? "";
        if (
          afterName === len ||
          isAsciiWhitespace(boundary) ||
          boundary === "/" ||
          boundary === ">"
        ) {
          let closePos = afterName;
          while (closePos < len && isAsciiWhitespace(html[closePos])) closePos++;
          if (closePos >= len || html[closePos] !== ">") {
            throw new Error(`HTML audit failed: malformed closing tag for <${tagName}>`);
          }
          closeIdx = found;
          closeTagEnd = closePos + 1;
          break;
        }
        searchFrom = afterName;
      }
      if (closeIdx === -1) {
        throw new Error(`HTML audit failed: unclosed <${tagName}> tag detected`);
      }
      rawText = html.slice(bodyStart, closeIdx);
      i = closeTagEnd;
    } else if (!selfClosing) {
      if (!inForeign) {
        if (tagName === "svg" || tagName === "math") {
          if (strictNoscriptInner) {
            throw new Error(`HTML audit failed: unsupported <${tagName}> inside <noscript>`);
          }
          nsStack.push({ tag: tagName, ns: tagName, integrationPoint: false });
        } else if (nsStack.length > 0 && !HTML_VOID_TAGS.has(tagName)) {
          nsStack.push({ tag: tagName, ns: "html", integrationPoint: false });
        }
      } else if (activeNs === "svg") {
        if (SVG_HTML_INTEGRATION_TAGS.has(tagName)) {
          nsStack.push({ tag: tagName, ns: "html", integrationPoint: true });
        } else {
          nsStack.push({ tag: tagName, ns: "svg", integrationPoint: false });
        }
      } else if (activeNs === "math") {
        if (MATHML_TEXT_INTEGRATION_TAGS.has(tagName)) {
          nsStack.push({ tag: tagName, ns: "math-text", integrationPoint: true });
        } else if (tagName === "annotation-xml") {
          const encodingAttr = attrs.find((attr) => attr.name === "encoding");
          const encodingVal = encodingAttr ? toAsciiLower(encodingAttr.value) : "";
          if (encodingVal === "text/html" || encodingVal === "application/xhtml+xml") {
            nsStack.push({ tag: "annotation-xml", ns: "html", integrationPoint: true });
          } else {
            nsStack.push({ tag: tagName, ns: "math", integrationPoint: false });
          }
        } else {
          nsStack.push({ tag: tagName, ns: "math", integrationPoint: false });
        }
      } else if (activeNs === "math-text") {
        // mglyph / malignmark return to MathML foreign context until closed
        nsStack.push({ tag: tagName, ns: "math", integrationPoint: false });
      }
    }

    elements.push({ tagName, attrs, rawText, unclosed, inForeign });
  }

  if (inSelect) {
    throw new Error("HTML audit failed: unclosed <select> tag detected");
  }

  if (nsStack.length > 0) {
    noteUnsupportedForeign(`unclosed foreign element <${nsStack[nsStack.length - 1].tag}>`);
  }

  return { elements, unsupportedForeignReason };
}

function auditHtmlElementList(elements, allowedFiles, options = {}) {
  const { allowScripts = true } = options;
  let scriptCount = 0;
  const noscriptBodies = [];

  for (const el of elements) {
    if (el.tagName === "iframe") {
      throw new Error("HTML audit failed: unexpected <iframe> detected");
    }
    if (el.tagName === "base") {
      throw new Error("HTML audit failed: unexpected <base> detected");
    }
    if (UNSUPPORTED_RAW_TEXT_TAGS.has(el.tagName)) {
      throw new Error(`HTML audit failed: unsupported raw-text element <${el.tagName}> detected`);
    }

    for (const attr of el.attrs) {
      if (attr.name.startsWith("=")) {
        throw new Error(`HTML audit failed: malformed attribute name (${attr.name})`);
      }
      if (/^on[a-z]+$/i.test(attr.name)) {
        throw new Error(`HTML audit failed: inline event handler detected (${attr.name})`);
      }
      if (URI_ATTR_NAMES.has(attr.name) && isJavaScriptUri(attr.value)) {
        throw new Error(`HTML audit failed: javascript: URI detected in ${attr.name}`);
      }
      if (attr.name === "values" && attr.value.split(";").some((entry) => isJavaScriptUri(entry))) {
        throw new Error("HTML audit failed: javascript: URI detected in values");
      }
      if (
        (attr.name === "srcset" || attr.name === "imagesrcset") &&
        attr.value.split(",").some((entry) => isJavaScriptUri(entry))
      ) {
        throw new Error(`HTML audit failed: javascript: URI detected in ${attr.name}`);
      }
    }

    if (el.tagName === "meta") {
      const isRefresh = el.attrs.some(
        (attr) => attr.name === "http-equiv" && toAsciiLower(attr.value.trim()) === "refresh",
      );
      if (isRefresh) {
        for (const attr of el.attrs) {
          if (attr.name !== "content") continue;
          const urlMatch =
            /^[\t\n\f\r ]*[0-9]+(?:\.[0-9]*)?[\t\n\f\r ]*(?:[;,][\t\n\f\r ]*|[\t\n\f\r ]+)(?:url[\t\n\f\r ]*=[\t\n\f\r ]*)?(?:"([^"]*)"|'([^']*)'|(.*))$/is.exec(
              attr.value,
            );
          const refreshTarget = urlMatch?.[1] ?? urlMatch?.[2] ?? urlMatch?.[3] ?? "";
          if (refreshTarget && isJavaScriptUri(refreshTarget)) {
            throw new Error("HTML audit failed: javascript: URI detected in meta refresh");
          }
        }
      }
    }

    if (el.tagName === "noscript" && !el.inForeign) {
      noscriptBodies.push(el.rawText);
    }

    if (el.tagName === "script") {
      if (!allowScripts) {
        throw new Error("HTML audit failed: unexpected <script> inside <noscript>");
      }
      if (el.inForeign) {
        throw new Error("HTML audit failed: unexpected <script> inside foreign content");
      }
      scriptCount++;
      if (el.unclosed) {
        throw new Error("HTML audit failed: unclosed <script> tag detected");
      }
      if (el.rawText.trim().length > 0) {
        throw new Error("HTML audit failed: unexpected inline <script> detected");
      }
      if (el.attrs.some((attr) => attr.name === "href" || attr.name === "xlink:href")) {
        throw new Error("HTML audit failed: unexpected href attribute on <script>");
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
          toAsciiLower(attr.value)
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

  for (const body of noscriptBodies) {
    const inner = scanHtmlElements(body, { strictNoscriptInner: true });
    auditHtmlElementList(inner.elements, allowedFiles, { allowScripts: false });
    if (inner.unsupportedForeignReason) {
      throw new Error(`HTML audit failed: ${inner.unsupportedForeignReason}`);
    }
  }

  return scriptCount;
}

function auditHtmlAssets(htmlText, allowedFiles) {
  // Parse actual HTML elements and decoded attribute values (ignoring comments and body text)
  // to reject dangerous constructs, inline <script> bodies, or unverified script/link assets.
  const { elements, unsupportedForeignReason } = scanHtmlElements(htmlText);
  const scriptCount = auditHtmlElementList(elements, allowedFiles, { allowScripts: true });

  if (unsupportedForeignReason) {
    throw new Error(`HTML audit failed: ${unsupportedForeignReason}`);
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
  const apiBaseUrl = new URL(githubApiBase);
  if (apiBaseUrl.username || apiBaseUrl.password) {
    throw new Error("GitHub API base URL must not include embedded credentials. Failing closed.");
  }
  if (apiBaseUrl.protocol !== "https:" && !isLoopbackOrigin(githubApiBase)) {
    throw new Error(
      `Remote GitHub API base must use https:// (got ${apiBaseUrl.protocol}). Failing closed.`,
    );
  }
  const shortSha = commit.slice(0, 12);
  const tag = `build-${shortSha}`;
  const releaseUrl = `${githubApiBase}/repos/${repository}/releases/tags/${tag}`;
  const ghHeaders = {
    Accept: "application/vnd.github+json",
    "User-Agent": "send-v2-verifier",
    ...(process.env.GITHUB_TOKEN && apiBaseUrl.protocol === "https:"
      ? { Authorization: `Bearer ${process.env.GITHUB_TOKEN}` }
      : {}),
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
  const isTrustedAssetUrl = (u) => {
    if (u.username || u.password) return false;
    if (options.allowCustomAssetHosts) {
      return u.protocol === "https:" || isLoopbackOrigin(u.origin);
    }
    return u.protocol === "https:" && ALLOWED_GITHUB_ASSET_HOSTS.has(u.hostname);
  };
  let currentAssetUrl = new URL(asset.browser_download_url);
  if (!isTrustedAssetUrl(currentAssetUrl)) {
    throw new Error(`Untrusted GitHub asset host: ${currentAssetUrl.hostname}. Failing closed.`);
  }

  const maxAssetRedirects = 5;
  let assetRes = null;
  for (let hop = 0; hop <= maxAssetRedirects; hop++) {
    assetRes = await fetch(currentAssetUrl.toString(), {
      method: "GET",
      headers: { "User-Agent": "send-v2-verifier" },
      cache: "no-store",
      redirect: "manual",
      signal: AbortSignal.timeout(20_000),
    });
    if (
      assetRes.status === 301 ||
      assetRes.status === 302 ||
      assetRes.status === 303 ||
      assetRes.status === 307 ||
      assetRes.status === 308
    ) {
      const location = assetRes.headers.get("location");
      await assetRes.body?.cancel();
      if (!location) {
        throw new Error(
          `GitHub asset redirect missing Location header (HTTP ${assetRes.status}). Failing closed.`,
        );
      }
      if (hop === maxAssetRedirects) {
        throw new Error("Too many redirects fetching GitHub build-manifest.json. Failing closed.");
      }
      const nextUrl = new URL(location, currentAssetUrl);
      if (!isTrustedAssetUrl(nextUrl)) {
        throw new Error(
          `Untrusted redirected GitHub asset host: ${nextUrl.hostname} (${nextUrl.protocol}). Failing closed.`,
        );
      }
      currentAssetUrl = nextUrl;
      continue;
    }
    break;
  }
  if (!assetRes || !assetRes.ok) {
    throw new Error(
      `Failed to fetch GitHub build-manifest.json asset (HTTP ${assetRes?.status ?? "unknown"}). Failing closed.`,
    );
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
