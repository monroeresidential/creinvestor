export interface ExtractedK1Hints {
  taxIdLast4: string | null;
  entityNameHint: string | null;
  offeringNameHint: string | null;
  taxYearHint: number | null;
}

const MAX_TEXT_CHARS = 32_768;

/**
 * Detects full SSNs (`123-45-6789`, `123_45_6789`, `123.45.6789`, `123–45–6789`, `123 - 45 - 6789`),
 * full EINs (`12-3456789`, `12_3456789`, `12.3456789`), or any contiguous run of 5+ digits.
 * Strictly enforces Plan v5 §3D so full TINs NEVER reach matching endpoints, filenames, D1, or backups.
 */
const TIN_SEP = "[\\s._\\-\\u2010-\\u2015\\u2212]{1,3}";
const TIN_LIKE_RE = new RegExp(
  `(?<!\\d)(?:\\d{3}${TIN_SEP}\\d{2}${TIN_SEP}\\d{4}|\\d{2}${TIN_SEP}\\d{7}|\\d{5,})(?!\\d)`,
  "g"
);

export function containsTinLikeSequence(input: string | null | undefined): boolean {
  if (!input) return false;
  TIN_LIKE_RE.lastIndex = 0;
  return TIN_LIKE_RE.test(input);
}

/**
 * Iteratively redacts all TIN-like sequences so removing an inner sequence
 * (e.g. `"123 99999 45 6789"` -> `"123 45 6789"`) can never reassemble a valid SSN/EIN.
 */
export function redactTinLikeText(input: string): string {
  let out = input;
  for (let pass = 0; pass < 5; pass++) {
    const next = out.replace(TIN_LIKE_RE, " ").replace(/\s+/g, " ").trim();
    if (next === out) break;
    out = next;
  }
  return containsTinLikeSequence(out) ? "" : out;
}

/**
 * Sanitizes a tax-document filename on BOTH client (before matching/upload) and server (before storage):
 * strips directory components, control chars, and ANY TIN-like digit sequence (5+ digits, SSN, EIN
 * separated by hyphens, spaces, underscores, dots, or Unicode dashes) so full TINs can never leak
 * into `documents.filename`, `Content-Disposition`, or R2 JSONL backups.
 */
function hasExcessiveNonYearDigits(text: string): boolean {
  // Strip legitimate tax-form numbers (tax years 2000..2099, Form 1065/1099/1120, K-1/K1) before counting digits.
  // Any tax filename still containing >= 5 digits could encode a split/obfuscated SSN or EIN!
  const stripped = text
    .replace(/(?<!\d)(?:20\d{2}|1065|1099|1120)(?!\d)/g, "")
    .replace(/\bk[-\s_]?1\b/gi, "");
  const digitCount = (stripped.match(/\d/g) ?? []).length;
  return digitCount >= 5;
}

export function sanitizeTaxFilename(raw: string): string {
  const base = raw.split(/[\\/]/).pop() ?? "tax-document.pdf";
  const lastDot = base.lastIndexOf(".");
  // Only treat the tail as a file extension if it is purely ASCII letters of length 2..5 (e.g. `.pdf`, `.png`, `.jpeg`, `.docx`).
  // Any tail containing digits (`.6789`, `.a123456789`, `.pdf6789`) is NEVER an extension and goes through full TIN redaction!
  const candidateExt = lastDot > 0 ? base.slice(lastDot) : "";
  const isRealExt = /^\.[A-Za-z]{2,5}$/.test(candidateExt);
  const ext = isRealExt ? candidateExt : "";
  const stemRaw = isRealExt ? base.slice(0, lastDot) : base;

  let stem = stemRaw;
  for (let pass = 0; pass < 5; pass++) {
    const next = stem
      .replace(TIN_LIKE_RE, " ")
      .replace(/[\x00-\x1f\x7f"\\;]/g, "_")
      .replace(/[_\s-]+/g, "_")
      .replace(/^[_.\s-]+|[_.\s-]+$/g, "")
      .trim();
    if (next === stem) break;
    stem = next;
  }

  const unsafeStem =
    !stem || containsTinLikeSequence(stem) || hasExcessiveNonYearDigits(stem);
  const finalStem = unsafeStem ? "tax-document" : stem.slice(0, 160);
  const assembled = `${finalStem}${ext}`.slice(0, 180);
  return containsTinLikeSequence(assembled) || hasExcessiveNonYearDigits(assembled)
    ? "tax-document"
    : assembled;
}

function cleanHintSnippet(raw: string): string | null {
  // Stop before subsequent K-1 box labels (e.g. "E Partner's TIN...", "Partnership's TIN", "Address")
  const stopped = raw
    .split(
      /\b(?:Partner['’]s|Partnership['’]s|Recipient['’]s|Payer['’]s|Identifying\s+number|TIN|SSN|EIN|Address|Street|City)\b/i
    )[0]
    ?.replace(/\b[A-Z]\s*$/, "")
    .trim();
  const redacted = redactTinLikeText((stopped ?? "").split(/\r?\n/)[0] ?? "");
  // Strip any leftover masked TIN markers like XXX-XX-1234
  const cleaned = redacted
    .replace(/(?:[Xx*]{2,3}[-\s._]?){1,2}\d{4}/g, "")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 120);
  if (cleaned.length < 2 || containsTinLikeSequence(cleaned)) {
    return null;
  }
  return cleaned;
}

const IRS_ADDRESS_SUFFIX =
  "(?:,\\s*address(?:,\\s*city(?:,\\s*state)?(?:,?\\s*and\\s+ZIP(?:\\s+code)?)?)?)?";

const PARTNER_NAME_RE = new RegExp(
  `(?:Name${IRS_ADDRESS_SUFFIX}\\s+for\\s+partner\\s+entered\\s+in\\s+E(?:\\s*\\([^)]{0,80}\\))?|Partner['’]s\\s+name${IRS_ADDRESS_SUFFIX}|Recipient['’]s\\s+name${IRS_ADDRESS_SUFFIX}|Investor\\s+name)\\s*[:\\-]?\\s*([A-Za-z][A-Za-z0-9 ,.&'-]{1,120})`,
  "i"
);

const PARTNERSHIP_NAME_RE = new RegExp(
  `(?:Partnership['’]s\\s+name${IRS_ADDRESS_SUFFIX}|Payer['’]s\\s+name${IRS_ADDRESS_SUFFIX}|Fund\\s+name)\\s*[:\\-]?\\s*([A-Za-z][A-Za-z0-9 ,.&'-]{1,120})`,
  "i"
);

/**
 * Pure helper to extract ONLY non-sensitive matching hints from raw K-1 text and filename.
 * Security invariant (Plan v5 §3D):
 * - Immediately discards full TIN digits; returns ONLY the last 4 digits (`\d{4}`).
 * - Prioritizes Partner/Recipient-anchored TIN fields (including the official IRS Box E label
 *   "Partner's SSN or TIN (Do not use TIN of a disregarded entity. See instructions.)") BEFORE
 *   generic patterns so the Partnership's own EIN (Box A) does not shadow the Partner's TIN.
 * - Iteratively redacts all TIN-like digit sequences from `entityNameHint` and `offeringNameHint`.
 * - Executed strictly in the browser; server NEVER parses untrusted PDFs and NEVER receives full TINs during matching.
 */
export function parseK1HintsFromText(text: string, filename: string): ExtractedK1Hints {
  const bounded = text.slice(0, MAX_TEXT_CHARS);

  // 1. Extract last-4 TIN — prioritize Partner/Recipient-labeled fields first so Partnership EIN doesn't win!
  let taxIdLast4: string | null = null;
  const tinPatterns = [
    // Official IRS Schedule K-1 Box E label (allows up to 120 non-digit chars for parenthetical IRS instructions and 1-3 separators)
    /(?:Partner['’]s|Recipient['’]s|Investor['’]s?)\s+(?:SSN\s+or\s+TIN|identifying\s+number|TIN|SSN|EIN)[^0-9Xx*\n]{0,120}(?:[Xx*]{3}[-\s._\u2010-\u2015\u2212]{1,3}[Xx*]{2}[-\s._\u2010-\u2015\u2212]{1,3}|[Xx*]{2}[-\s._\u2010-\u2015\u2212]{1,3}[Xx*]{3}|\d{3}[-\s._\u2010-\u2015\u2212]{1,3}\d{2}[-\s._\u2010-\u2015\u2212]{1,3}|\d{2}[-\s._\u2010-\u2015\u2212]{1,3}\d{3}|[Xx*]{5})(\d{4})\b/i,
    // Masked patterns (almost always partner TIN on K-1s since partnership EIN is unmasked)
    /(?:X{3}|x{3}|\*{3})-(?:X{2}|x{2}|\*{2})-(\d{4})\b/,
    /(?:X{2}|x{2}|\*{2})-(?:X{3}|x{3}|\*{3})(\d{4})\b/,
    // Generic fallback patterns (keeps ONLY last 4 digits, immediately discarding prefix!)
    /\b\d{3}-\d{2}-(\d{4})\b/,
    /\b\d{2}-\d{3}(\d{4})\b/,
    /(?:TIN|SSN|EIN|Tax\s*ID|Identifying\s*number)[^\d\n]{0,30}(?:[\*Xx-]{2,7})(\d{4})\b/i,
  ];
  for (const re of tinPatterns) {
    const match = re.exec(bounded);
    if (match?.[1]) {
      taxIdLast4 = match[1];
      break;
    }
  }

  // 2. Extract tax year near Schedule K-1 / Form 1065 / filename (digit boundaries so `2025_K1.pdf` matches)
  let taxYearHint: number | null = null;
  const safeFilename = sanitizeTaxFilename(filename);
  const yearSources = [
    /(?:Schedule\s+K-1|Form\s+1065|Tax\s+Year|For\s+calendar\s+year).{0,40}(?<!\d)(20[1-3]\d)(?!\d)/i.exec(
      bounded
    )?.[1],
    /(?<!\d)(20[1-3]\d)(?!\d)/.exec(safeFilename)?.[1],
    /(?<!\d)(20[1-3]\d)(?!\d)/.exec(bounded)?.[1],
  ];
  for (const cand of yearSources) {
    if (cand) {
      const yr = Number(cand);
      if (yr >= 2000 && yr <= 2100) {
        taxYearHint = yr;
        break;
      }
    }
  }

  // 3. Extract partner / entity name hint (strictly redacted of any TIN-like digits!)
  let entityNameHint: string | null = null;
  const partnerMatch = PARTNER_NAME_RE.exec(bounded);
  if (partnerMatch?.[1]) {
    entityNameHint = cleanHintSnippet(partnerMatch[1]);
  }
  if (!entityNameHint) {
    const stem = safeFilename
      .replace(/\.pdf$/i, "")
      .replace(/[_-]+/g, " ")
      .replace(/(?<!\d)20\d{2}(?!\d)/g, "")
      .replace(/\b(k1|schedule|form|1065|tax)\b/gi, "")
      .replace(/\s+/g, " ")
      .trim();
    entityNameHint = cleanHintSnippet(stem);
  }

  // 4. Extract partnership / offering name hint (strictly redacted of any TIN-like digits!)
  let offeringNameHint: string | null = null;
  const partnershipMatch = PARTNERSHIP_NAME_RE.exec(bounded);
  if (partnershipMatch?.[1]) {
    offeringNameHint = cleanHintSnippet(partnershipMatch[1]);
  }

  return {
    taxIdLast4,
    entityNameHint,
    offeringNameHint,
    taxYearHint,
  };
}
