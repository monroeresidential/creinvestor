import { createElement, Fragment, type ReactNode } from "react";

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

function isSafeHref(href: string): boolean {
  const trimmed = href.trim().toLowerCase();
  return trimmed.startsWith("https://") || trimmed.startsWith("mailto:");
}

function domNodeToReact(node: Node, key: string): ReactNode {
  if (node.nodeType === Node.TEXT_NODE) {
    return node.textContent;
  }
  if (node.nodeType !== Node.ELEMENT_NODE) {
    return null;
  }

  const el = node as HTMLElement;
  const tag = el.tagName.toLowerCase();
  if (!ALLOWED_TAGS.has(tag)) {
    return null;
  }

  if (tag === "br" || tag === "hr") {
    return createElement(tag, { key });
  }

  const children: ReactNode[] = [];
  el.childNodes.forEach((child, idx) => {
    const rendered = domNodeToReact(child, `${key}-${idx}`);
    if (rendered !== null && rendered !== undefined) {
      children.push(rendered);
    }
  });

  if (tag === "a") {
    const href = el.getAttribute("href") ?? "";
    if (!isSafeHref(href)) {
      return createElement(Fragment, { key }, children);
    }
    return createElement(
      "a",
      {
        key,
        href,
        target: "_blank",
        rel: "noopener noreferrer",
        className: "text-emerald-400 underline hover:text-emerald-300",
      },
      children
    );
  }

  const classMap: Record<string, string> = {
    h1: "text-lg font-semibold text-white mt-3 mb-1",
    h2: "text-base font-semibold text-white mt-3 mb-1",
    h3: "text-sm font-semibold text-white mt-2 mb-1",
    p: "mb-2 leading-relaxed",
    ul: "list-disc pl-5 mb-2 space-y-1",
    ol: "list-decimal pl-5 mb-2 space-y-1",
    blockquote: "border-l-2 border-emerald-500/40 pl-3 italic text-slate-300 my-2",
    code: "rounded bg-slate-800 px-1 py-0.5 font-mono text-xs text-emerald-300",
    pre: "rounded-lg bg-slate-950 p-3 font-mono text-xs overflow-x-auto my-2",
    table: "w-full border-collapse text-xs my-2",
    th: "border border-slate-700 bg-slate-900 px-2 py-1 text-left text-slate-200",
    td: "border border-slate-800 px-2 py-1 text-slate-300",
  };

  return createElement(tag, { key, className: classMap[tag] }, children);
}

/**
 * Renders server-sanitized HTML into React elements using DOMParser + strict allowlist
 * (zero `dangerouslySetInnerHTML`, zero inline styles).
 */
export function SafeHtmlView({ html }: { html: string }) {
  if (typeof DOMParser === "undefined") {
    return <p className="text-sm text-slate-300">{html.replace(/<[^>]+>/g, "")}</p>;
  }
  const doc = new DOMParser().parseFromString(html, "text/html");
  const nodes: ReactNode[] = [];
  doc.body.childNodes.forEach((child, idx) => {
    const rendered = domNodeToReact(child, `n-${idx}`);
    if (rendered !== null && rendered !== undefined) {
      nodes.push(rendered);
    }
  });
  return <div className="text-sm text-slate-200">{nodes}</div>;
}
