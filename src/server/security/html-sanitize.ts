/**
 * Strict, fail-closed HTML allowlist sanitizer for Investor Updates (Plan v5 Commit 5).
 * Runs on BOTH save (server) and render (defensive double-sanitization).
 *
 * Security policy:
 * - Only allows safe semantic formatting tags (`p`, `br`, `strong`, `b`, `em`, `i`, `u`,
 *   `h1`–`h4`, `ul`, `ol`, `li`, `blockquote`, `a`, `hr`, `table`, `thead`, `tbody`, `tr`, `th`, `td`, `code`, `pre`).
 * - Completely drops dangerous containers (`script`, `style`, `iframe`, `object`, `embed`, `svg`, `math`, `form`, `textarea`, `title`, `noscript`) AND their inner text!
 * - Strips ALL attributes except `href` on `<a>`, strictly requiring `https://` or `mailto:` and forcing `rel="noopener noreferrer" target="_blank"`.
 * - Zero `style=` attributes, zero `on*=` handlers, zero `<img>` tracking pixels, zero HTML comments.
 */

const ALLOWED_TAGS = new Set([
  "p",
  "br",
  "strong",
  "b",
  "em",
  "i",
  "u",
  "h1",
  "h2",
  "h3",
  "h4",
  "ul",
  "ol",
  "li",
  "blockquote",
  "a",
  "hr",
  "table",
  "thead",
  "tbody",
  "tr",
  "th",
  "td",
  "code",
  "pre",
]);

const VOID_TAGS = new Set(["br", "hr"]);

const DROP_CONTENT_TAGS = new Set([
  "script",
  "style",
  "iframe",
  "object",
  "embed",
  "svg",
  "math",
  "form",
  "textarea",
  "title",
  "noscript",
  "template",
]);

export function escapeHtmlText(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function decodeBasicEntities(input: string): string {
  // Single-pass entity decoder so neither `&amp;lt;` nor `&#38;lt;` can ever be double-decoded.
  return input.replace(
    /&#x([0-9a-fA-F]+);?|&#(\d+);?|&(lt|gt|quot|apos|nbsp|amp);/gi,
    (_match, hex: string | undefined, dec: string | undefined, named: string | undefined) => {
      if (hex) {
        const cp = Number.parseInt(hex, 16);
        return Number.isFinite(cp) && cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : "";
      }
      if (dec) {
        const cp = Number.parseInt(dec, 10);
        return Number.isFinite(cp) && cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : "";
      }
      switch ((named ?? "").toLowerCase()) {
        case "lt":
          return "<";
        case "gt":
          return ">";
        case "quot":
          return '"';
        case "apos":
          return "'";
        case "nbsp":
          return " ";
        case "amp":
          return "&";
        default:
          return "";
      }
    }
  );
}

function sanitizeHref(rawHref: string): string | null {
  const decoded = decodeBasicEntities(rawHref)
    .replace(/[\x00-\x20\x7f]+/g, "")
    .trim();
  if (!decoded) return null;
  const lower = decoded.toLowerCase();
  if (lower.startsWith("https://")) {
    try {
      const parsed = new URL(decoded);
      if (parsed.protocol === "https:") {
        return parsed.toString();
      }
    } catch {
      return null;
    }
    return null;
  }
  if (lower.startsWith("mailto:")) {
    const addr = decoded.slice("mailto:".length);
    if (/^[^\s@<>"]+@[^\s@<>"]+\.[^\s@<>"]+$/.test(addr)) {
      return `mailto:${addr}`;
    }
    return null;
  }
  return null;
}

function extractHrefAttr(attrText: string): string | null {
  const match = /(?:^|\s)href\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/i.exec(attrText);
  if (!match) return null;
  const raw = match[1] ?? match[2] ?? match[3] ?? "";
  return sanitizeHref(raw);
}

/**
 * Tokenizes and rebuilds sanitized HTML with balanced open/close tags.
 */
export function sanitizeUpdateHtml(rawHtml: string): string {
  // Strip HTML comments and CDATA/processing instructions first
  const withoutComments = rawHtml
    .replace(/<!--[\s\S]*?-->/g, "")
    .replace(/<!\[CDATA\[[\s\S]*?\]\]>/g, "")
    .replace(/<\?[\s\S]*?\?>/g, "");

  const tokenRe = /<\/?([a-zA-Z][a-zA-Z0-9:-]*)(\s[^<>]*)?\/?>|[^<]+|</g;
  const output: string[] = [];
  const openStack: string[] = [];
  let dropDepth = 0;
  let dropTag: string | null = null;

  let match: RegExpExecArray | null;
  while ((match = tokenRe.exec(withoutComments)) !== null) {
    const token = match[0];

    if (token === "<") {
      if (dropDepth === 0) output.push("&lt;");
      continue;
    }

    if (!token.startsWith("<")) {
      if (dropDepth === 0) {
        output.push(escapeHtmlText(decodeBasicEntities(token)));
      }
      continue;
    }

    const isClosing = token.startsWith("</");
    const tagName = (match[1] ?? "").toLowerCase();
    const attrText = match[2] ?? "";

    if (DROP_CONTENT_TAGS.has(tagName)) {
      if (!isClosing && !token.endsWith("/>")) {
        if (dropDepth === 0) {
          dropTag = tagName;
        }
        if (dropTag === tagName) {
          dropDepth += 1;
        }
      } else if (isClosing && dropTag === tagName && dropDepth > 0) {
        dropDepth -= 1;
        if (dropDepth === 0) dropTag = null;
      }
      continue;
    }

    if (dropDepth > 0) {
      continue;
    }

    if (!ALLOWED_TAGS.has(tagName)) {
      continue;
    }

    if (VOID_TAGS.has(tagName)) {
      if (!isClosing) {
        output.push(`<${tagName}>`);
      }
      continue;
    }

    if (isClosing) {
      const idx = openStack.lastIndexOf(tagName);
      if (idx !== -1) {
        for (let i = openStack.length - 1; i >= idx; i--) {
          output.push(`</${openStack[i]!}>`);
        }
        openStack.length = idx;
      }
      continue;
    }

    if (tagName === "a") {
      const safeHref = extractHrefAttr(attrText);
      if (!safeHref) {
        // Render link text without an unsafe anchor
        continue;
      }
      output.push(
        `<a href="${escapeHtmlText(safeHref)}" rel="noopener noreferrer" target="_blank">`
      );
      openStack.push("a");
      continue;
    }

    output.push(`<${tagName}>`);
    openStack.push(tagName);
  }

  // Close any unclosed allowed tags in LIFO order
  for (let i = openStack.length - 1; i >= 0; i--) {
    output.push(`</${openStack[i]!}>`);
  }

  return output.join("").trim();
}

export function htmlToPlainText(sanitizedHtml: string): string {
  return decodeBasicEntities(
    sanitizedHtml
      .replace(/<\s*br\s*\/?>/gi, "\n")
      .replace(/<\/(p|div|h1|h2|h3|h4|li|tr|blockquote|pre)>/gi, "\n")
      .replace(/<hr\s*\/?>/gi, "\n---\n")
      .replace(/<[^>]+>/g, "")
  )
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}
