import { utf8Decode } from "@server/crypto/encoding";
import { primaryDb } from "@server/db/primary";
import type { Env } from "@server/env";
import { appendAuditLog } from "@server/security/audit-client";
import { sanitizeEmailHeaderText } from "@server/security/direct-email";
import { sha256Hex } from "@server/security/totp";

const MAX_INBOUND_RAW_BYTES = 256 * 1024; // 256 KiB hard cap on inbound MIME body reading
const MAX_STORED_BODY_CHARS = 4_000;

async function readBoundedStream(stream: ReadableStream<Uint8Array>, maxBytes: number): Promise<Uint8Array> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (total < maxBytes) {
      const { value, done } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      const remaining = maxBytes - total;
      if (value.byteLength > remaining) {
        chunks.push(value.subarray(0, remaining));
        total += remaining;
        break;
      }
      chunks.push(value);
      total += value.byteLength;
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}

function decodeQuotedPrintable(input: string): string {
  const unfolded = input.replace(/=\r?\n/g, "");
  const bytes: number[] = [];
  for (let i = 0; i < unfolded.length; i++) {
    const ch = unfolded[i]!;
    if (ch === "=" && i + 2 < unfolded.length && /^[0-9a-fA-F]{2}$/.test(unfolded.slice(i + 1, i + 3))) {
      bytes.push(Number.parseInt(unfolded.slice(i + 1, i + 3), 16));
      i += 2;
    } else {
      bytes.push(ch.charCodeAt(0) & 0xff);
    }
  }
  try {
    return new TextDecoder("utf-8", { fatal: false }).decode(new Uint8Array(bytes));
  } catch {
    return unfolded;
  }
}

function decodeTransferEncoding(body: string, headers: string): string {
  const cteMatch = /content-transfer-encoding\s*:\s*([a-z0-9-]+)/i.exec(headers);
  const cte = cteMatch?.[1]?.toLowerCase() ?? "";
  if (cte === "quoted-printable") {
    return decodeQuotedPrintable(body);
  }
  if (cte === "base64") {
    try {
      const compact = body.replace(/\s+/g, "");
      const bin = atob(compact);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
    } catch {
      return body;
    }
  }
  return body;
}

function extractPlainTextRecursive(rawSection: string, depth = 0): string {
  if (depth > 4) return "";
  const splitIdx = rawSection.search(/\r?\n\r?\n/);
  const headersRaw = splitIdx >= 0 ? rawSection.slice(0, splitIdx) : "";
  const bodyRaw = splitIdx >= 0 ? rawSection.slice(splitIdx).replace(/^\r?\n\r?\n/, "") : rawSection;

  const boundaryMatch = /boundary\s*=\s*"?([^"\s;]+)"?/i.exec(headersRaw);
  if (boundaryMatch?.[1]) {
    const parts = bodyRaw.split(`--${boundaryMatch[1]}`);
    for (const part of parts) {
      const trimmed = part.trimStart();
      if (!trimmed || trimmed.startsWith("--")) continue;
      const partSplit = part.search(/\r?\n\r?\n/);
      if (partSplit < 0) continue;
      const partHeaders = part.slice(0, partSplit);
      if (/content-type\s*:\s*multipart\//i.test(partHeaders)) {
        const nested = extractPlainTextRecursive(part, depth + 1);
        if (nested) return nested;
      } else if (/content-type\s*:\s*text\/plain/i.test(partHeaders)) {
        const partBody = part.slice(partSplit).replace(/^\r?\n\r?\n/, "");
        return decodeTransferEncoding(partBody, partHeaders);
      }
    }
    return "";
  }

  const decoded = decodeTransferEncoding(bodyRaw, headersRaw);
  if (/content-type\s*:\s*text\/html/i.test(headersRaw)) {
    return decoded.replace(/<[^>]+>/g, " ");
  }
  return decoded;
}

/**
 * Extracts bounded plain-text reply content from a raw RFC 5322 / MIME message (supporting nested multipart,
 * quoted-printable, and base64 parts). NEVER stores raw HTML or email attachments into CRM!
 */
export function extractSafePlainTextFromRawEmail(rawText: string): string {
  const plain = extractPlainTextRecursive(rawText, 0);
  return plain
    .replace(/\r\n/g, "\n")
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, "")
    .replace(/[ \t]+\n/g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim()
    .slice(0, MAX_STORED_BODY_CHARS);
}

/**
 * Strips RFC 8601 / RFC 5322 parenthesized comments (including nested comments) so
 * attacker-controlled comment text cannot smuggle `,`, `;`, or `dmarc=pass` tokens.
 */
function stripRfcComments(input: string): string {
  let out = "";
  let depth = 0;
  let inQuotes = false;
  let escaped = false;
  for (let i = 0; i < input.length; i++) {
    const ch = input[i]!;
    if (escaped) {
      if (depth === 0) out += ch;
      escaped = false;
      continue;
    }
    if (ch === "\\") {
      escaped = true;
      if (depth === 0) out += ch;
      continue;
    }
    if (depth === 0 && ch === '"') {
      inQuotes = !inQuotes;
      out += ch;
      continue;
    }
    if (!inQuotes) {
      if (ch === "(") {
        depth += 1;
        out += " ";
        continue;
      }
      if (ch === ")") {
        if (depth > 0) depth -= 1;
        continue;
      }
    }
    if (depth === 0) out += ch;
  }
  return out;
}

/**
 * Extracts a single RFC 5322 email address from a `From:` header value (rejecting multiple addresses
 * or malformed syntax so header-splitting attacks cannot pass).
 */
export function parseSingleHeaderEmailAddress(rawHeader: string | null | undefined): string | null {
  if (!rawHeader) return null;
  const cleaned = stripRfcComments(rawHeader).trim();
  if (!cleaned) return null;
  // Reject multiple addresses separated by commas outside quoted display names
  let inQuotes = false;
  let escaped = false;
  for (const ch of cleaned) {
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\") {
      escaped = true;
      continue;
    }
    if (ch === '"') {
      inQuotes = !inQuotes;
      continue;
    }
    if (!inQuotes && ch === ",") return null;
  }
  const angleMatches = [...cleaned.matchAll(/<([^<>\s@]+@[^<>\s@]+)>/g)];
  let addr: string | null = null;
  if (angleMatches.length > 1) return null;
  if (angleMatches.length === 1) {
    addr = angleMatches[0]![1]!.trim().toLowerCase();
  } else {
    if (!/^[^\s<>@]+@[^\s<>@]+$/.test(cleaned)) return null;
    addr = cleaned.toLowerCase();
  }
  if (!/^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i.test(addr)) {
    return null;
  }
  return addr;
}

function extractDomainFromAddrOrDomain(raw: string): string | null {
  const cleaned = raw.trim().replace(/^["'<]+|["'>]+$/g, "").toLowerCase();
  if (!cleaned) return null;
  const atIdx = cleaned.lastIndexOf("@");
  const dom = atIdx >= 0 ? cleaned.slice(atIdx + 1) : cleaned;
  if (!/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(dom)) return null;
  return dom;
}

function extractHeaderValueFromRaw(rawText: string, headerName: string): string | null {
  const splitIdx = rawText.search(/\r?\n\r?\n/);
  const headersRaw = splitIdx >= 0 ? rawText.slice(0, splitIdx) : rawText;
  const unfolded = headersRaw.replace(/\r?\n[ \t]+/g, " ");
  const target = headerName.toLowerCase();
  for (const line of unfolded.split(/\r?\n/)) {
    const colon = line.indexOf(":");
    if (colon <= 0) continue;
    if (line.slice(0, colon).trim().toLowerCase() === target) {
      return line.slice(colon + 1).trim();
    }
  }
  return null;
}

const TRUSTED_CLOUDFLARE_AUTHSERV_RE = /^(?:[a-z0-9-]+\.)*cloudflare\.net$/i;

/**
 * Verifies inbound sender authentication from ONLY the topmost Cloudflare Email Routing
 * `Authentication-Results` header AND binds the passing result to the returned authenticated
 * sender identity (M5 — blocks forged downstream `Authentication-Results` headers AND
 * envelope-vs-`From:` mismatch spoofing!).
 *
 * Passing paths (either succeeds):
 * 1. `dmarc=pass` with `header.from=<domain>` matching the single `From:` header email's domain
 *    -> returns that authenticated `From:` header email address.
 * 2. `spf=pass` with `smtp.mailfrom=<addr-or-domain>` matching `envelopeFrom` domain AND
 *    `dkim=pass` with `header.d=<domain>` matching `envelopeFrom` domain (and consistent with `From:` if present)
 *    -> returns `envelopeFrom`.
 */
export function verifyInboundEmailAuthAndResolveSender(options: {
  headers: Headers;
  envelopeFrom: string;
  rawHeaderFrom?: string | null;
}): { ok: true; authenticatedEmail: string } | { ok: false; reason: string } {
  const authResultsRaw = options.headers.get("authentication-results");
  if (!authResultsRaw) {
    return { ok: false, reason: "Missing Authentication-Results header" };
  }

  // Strip comments first, then take ONLY the topmost comma-delimited Authentication-Results header
  // (in Fetch Headers, `headers.get()` joins multiple headers with ", " in top-to-bottom order, so
  // Cloudflare's prepended header is ALWAYS entry 0 and any attacker-injected header is entry >= 1).
  // Handle `\"` escapes and reject unmatched quotes so a stray quote can never merge a forged header.
  const uncommented = stripRfcComments(authResultsRaw);
  let topmostHeader = uncommented;
  let inQuotes = false;
  let escaped = false;
  for (let i = 0; i < uncommented.length; i++) {
    const ch = uncommented[i]!;
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\") {
      escaped = true;
      continue;
    }
    if (ch === '"') {
      inQuotes = !inQuotes;
    } else if (!inQuotes && ch === ",") {
      topmostHeader = uncommented.slice(0, i);
      break;
    }
  }
  if (inQuotes) {
    return { ok: false, reason: "Malformed quotes in Authentication-Results header" };
  }

  const semiIdx = topmostHeader.indexOf(";");
  if (semiIdx <= 0) {
    return { ok: false, reason: "Malformed Authentication-Results header" };
  }
  const authServId = topmostHeader.slice(0, semiIdx).trim().toLowerCase();
  if (!TRUSTED_CLOUDFLARE_AUTHSERV_RE.test(authServId)) {
    return { ok: false, reason: "Untrusted Authentication-Results server id" };
  }

  const clauses = topmostHeader
    .slice(semiIdx + 1)
    .split(";")
    .map((c) => c.trim())
    .filter(Boolean);

  const envelopeEmail = parseSingleHeaderEmailAddress(options.envelopeFrom);
  const envelopeDomain = envelopeEmail ? envelopeEmail.split("@")[1]! : null;
  const headerFromRaw = options.headers.get("from") ?? options.rawHeaderFrom ?? null;
  const headerFromEmail = parseSingleHeaderEmailAddress(headerFromRaw);
  const headerFromDomain = headerFromEmail ? headerFromEmail.split("@")[1]! : null;

  // Path A: DMARC pass bound strictly to header.from domain == single From: header domain
  for (const clause of clauses) {
    if (/^dmarc\s*=\s*pass\b/i.test(clause)) {
      const hfMatch = /\bheader\.from\s*=\s*([^\s;]+)/i.exec(clause);
      const dmarcDomain = hfMatch?.[1] ? extractDomainFromAddrOrDomain(hfMatch[1]) : null;
      if (dmarcDomain && headerFromEmail && headerFromDomain && dmarcDomain === headerFromDomain) {
        return { ok: true, authenticatedEmail: headerFromEmail };
      }
    }
  }

  // Path B: SPF pass (smtp.mailfrom matches envelope domain) AND DKIM pass (header.d matches envelope domain)
  // AND if a From: header is present, it must equal the authenticated envelope address (no display-vs-envelope split).
  let spfMatchesEnvelope = false;
  let dkimMatchesEnvelope = false;
  if (envelopeEmail && envelopeDomain) {
    for (const clause of clauses) {
      if (/^spf\s*=\s*pass\b/i.test(clause)) {
        const mfMatch = /\bsmtp\.mailfrom\s*=\s*([^\s;]+)/i.exec(clause);
        const spfDomain = mfMatch?.[1] ? extractDomainFromAddrOrDomain(mfMatch[1]) : null;
        if (spfDomain && spfDomain === envelopeDomain) {
          spfMatchesEnvelope = true;
        }
      }
      if (/^dkim\s*=\s*pass\b/i.test(clause)) {
        const hdMatch = /\bheader\.d\s*=\s*([^\s;]+)/i.exec(clause);
        const dkimDomain = hdMatch?.[1] ? extractDomainFromAddrOrDomain(hdMatch[1]) : null;
        if (dkimDomain && dkimDomain === envelopeDomain) {
          dkimMatchesEnvelope = true;
        }
      }
    }
    if (spfMatchesEnvelope && dkimMatchesEnvelope) {
      if (headerFromRaw && headerFromEmail !== envelopeEmail) {
        return { ok: false, reason: "From header does not match authenticated envelope sender" };
      }
      return { ok: true, authenticatedEmail: envelopeEmail };
    }
  }

  return { ok: false, reason: "Sender email authentication (DMARC or SPF+DKIM bound to sender) failed" };
}

/**
 * Optional Cloudflare Email Routing inbound handler (`email()` on dedicated reply subdomain, e.g. `reply.sponsor.com`).
 * Security invariants (Plan v5 §2 & Commit 7):
 * - Disabled unless `firm_settings.inbound_reply_domain` is explicitly configured.
 * - Rejects any message whose recipient domain does not match `inbound_reply_domain`.
 * - Requires topmost Cloudflare `Authentication-Results` verifying DMARC (bound to `From:` domain)
 *   OR SPF+DKIM (bound to envelope domain & consistent with `From:`) — M5.
 * - Matches ONLY existing non-archived CRM contacts using the authenticated sender email (never creates unauthenticated contacts).
 * - Stores bounded plain text only (max 256 KiB read, 4,000 chars stored; never stores HTML or attachments).
 * - Deduplicates retries via `Message-ID` hash (`activities.inbound_message_id_hash`).
 */
export async function handleInboundSubdomainEmail(
  message: ForwardableEmailMessage,
  env: Env
): Promise<{ logged: boolean; reason?: string; activityId?: string }> {
  const db = primaryDb(env.DB);
  const firm = await db
    .prepare("SELECT inbound_reply_domain FROM firm_settings WHERE id = 'default'")
    .first<{ inbound_reply_domain: string | null }>();

  const configuredDomain = firm?.inbound_reply_domain?.trim().toLowerCase() ?? null;
  if (!configuredDomain) {
    message.setReject("Inbound email routing is not enabled on this instance");
    return { logged: false, reason: "INBOUND_DISABLED" };
  }

  const toAddr = (message.to ?? "").trim().toLowerCase();
  const toDomain = toAddr.split("@")[1] ?? "";
  if (!toDomain || toDomain !== configuredDomain) {
    message.setReject("Recipient domain does not match configured reply subdomain");
    return { logged: false, reason: "DOMAIN_MISMATCH" };
  }

  const rawBytes = await readBoundedStream(message.raw, MAX_INBOUND_RAW_BYTES);
  const rawText = utf8Decode(rawBytes);
  const rawHeaderFrom = extractHeaderValueFromRaw(rawText, "from");

  const authCheck = verifyInboundEmailAuthAndResolveSender({
    headers: message.headers,
    envelopeFrom: message.from ?? "",
    rawHeaderFrom,
  });
  if (!authCheck.ok) {
    message.setReject(authCheck.reason);
    return { logged: false, reason: "AUTH_FAILED" };
  }

  const contact = await db
    .prepare("SELECT id FROM contacts WHERE LOWER(email) = ?1 AND status != 'archived' LIMIT 1")
    .bind(authCheck.authenticatedEmail)
    .first<{ id: string }>();

  if (!contact) {
    // Reject cleanly without creating unauthenticated CRM records
    message.setReject("Sender is not a registered contact");
    return { logged: false, reason: "UNKNOWN_SENDER" };
  }

  const subjectHeader = message.headers.get("subject") ?? "(No subject)";
  const cleanSubject = sanitizeEmailHeaderText(subjectHeader).slice(0, 200) || "(No subject)";
  const cleanBody = extractSafePlainTextFromRawEmail(rawText) || "(Empty plain-text body)";

  const msgIdHeader = message.headers.get("message-id")?.trim();
  const msgIdHash = msgIdHeader
    ? await sha256Hex(`inbound:${configuredDomain}:${msgIdHeader}`)
    : null;

  const activityId = crypto.randomUUID();
  const nowIso = new Date().toISOString();

  const ins = await db
    .prepare(
      `INSERT INTO activities (
         id, contact_id, offering_id, activity_type, subject, body, occurred_at,
         created_by_user_id, created_at, inbound_message_id_hash
       ) VALUES (?1, ?2, NULL, 'email_inbound', ?3, ?4, ?5, NULL, ?5, ?6)
       ON CONFLICT(inbound_message_id_hash) WHERE inbound_message_id_hash IS NOT NULL DO NOTHING`
    )
    .bind(activityId, contact.id, cleanSubject, cleanBody, nowIso, msgIdHash)
    .run();

  if ((ins.meta?.changes ?? 0) === 0) {
    return { logged: false, reason: "DUPLICATE_MESSAGE_ID" };
  }

  await appendAuditLog(env, {
    actorId: null,
    actorRole: "system",
    action: "email.inbound_logged",
    targetType: "contact",
    targetId: contact.id,
    metadata: {
      activityId,
      replyDomain: configuredDomain,
      bodyLength: cleanBody.length,
    },
  }).catch(() => {});

  return { logged: true, activityId };
}
