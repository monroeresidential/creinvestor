/**
 * Formula-injection-safe CSV serializer & RFC 4180 parser, plus exact integer-cent money formatting/parsing.
 *
 * Security policy (Plan v5 §3E):
 * - Neutralizes spreadsheet formula triggers: leading `=`, `+`, `@`, `\t`, `\r`,
 *   and leading `-` ONLY on non-numeric cells (so negative currency values like `-1500.00` stay numeric).
 * - Also neutralizes leading ASCII spaces followed by a formula trigger.
 */

const PURE_NEGATIVE_NUMBER_RE = /^-\d+(?:\.\d+)?$/;
const DANGEROUS_LEADING_RE = /^[\t\r=+@]/;
const SPACED_FORMULA_RE = /^[ ]+[=+@-]/;

export function sanitizeCsvCell(value: string | number | boolean | null | undefined): string {
  if (value === null || value === undefined) {
    return "";
  }
  const str = String(value);
  if (str.length === 0) {
    return "";
  }

  let safe = str;
  if (DANGEROUS_LEADING_RE.test(str)) {
    safe = `'${str}`;
  } else if (str.startsWith("-") && !PURE_NEGATIVE_NUMBER_RE.test(str)) {
    safe = `'${str}`;
  } else if (SPACED_FORMULA_RE.test(str)) {
    const trimmed = str.trimStart();
    if (!(trimmed.startsWith("-") && PURE_NEGATIVE_NUMBER_RE.test(trimmed))) {
      safe = `'${str}`;
    }
  }

  if (/[",\r\n]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

export function serializeCsv(
  headers: readonly string[],
  rows: ReadonlyArray<ReadonlyArray<string | number | boolean | null | undefined>>
): string {
  const lines: string[] = [headers.map((h) => sanitizeCsvCell(h)).join(",")];
  for (const row of rows) {
    lines.push(row.map((cell) => sanitizeCsvCell(cell)).join(","));
  }
  return `${lines.join("\r\n")}\r\n`;
}

export const MAX_CSV_IMPORT_BYTES = 1024 * 1024; // 1 MiB
export const MAX_CSV_IMPORT_ROWS = 2000;

export interface ParsedCsv {
  headers: string[];
  rows: Array<Record<string, string>>;
}

/**
 * Strict RFC 4180 CSV parser supporting quoted fields, escaped quotes (`""`), and CRLF/LF newlines.
 */
export function parseCsvText(rawText: string): ParsedCsv {
  const text = rawText.startsWith("\uFEFF") ? rawText.slice(1) : rawText;
  const records: string[][] = [];
  let currentRecord: string[] = [];
  let field = "";
  let inQuotes = false;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (inQuotes) {
      if (ch === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
      continue;
    }

    if (ch === '"' && field.length === 0) {
      inQuotes = true;
    } else if (ch === ",") {
      currentRecord.push(field);
      field = "";
    } else if (ch === "\r") {
      if (text[i + 1] === "\n") {
        i += 1;
      }
      currentRecord.push(field);
      field = "";
      if (currentRecord.some((c) => c.trim().length > 0)) {
        records.push(currentRecord);
      }
      currentRecord = [];
    } else if (ch === "\n") {
      currentRecord.push(field);
      field = "";
      if (currentRecord.some((c) => c.trim().length > 0)) {
        records.push(currentRecord);
      }
      currentRecord = [];
    } else {
      field += ch;
    }
  }

  if (inQuotes) {
    throw new Error("Malformed CSV: unterminated quoted field");
  }
  if (field.length > 0 || currentRecord.length > 0) {
    currentRecord.push(field);
    if (currentRecord.some((c) => c.trim().length > 0)) {
      records.push(currentRecord);
    }
  }

  if (records.length === 0) {
    return { headers: [], rows: [] };
  }

  const headers = records[0]!.map((h) => h.trim().toLowerCase());
  const dataRecords = records.slice(1);
  if (dataRecords.length > MAX_CSV_IMPORT_ROWS) {
    throw new Error(`CSV exceeds maximum of ${MAX_CSV_IMPORT_ROWS} rows per import`);
  }

  const rows: Array<Record<string, string>> = [];
  for (const rec of dataRecords) {
    const obj: Record<string, string> = {};
    for (let idx = 0; idx < headers.length; idx++) {
      const key = headers[idx]!;
      if (!key) continue;
      obj[key] = (rec[idx] ?? "").trim();
    }
    rows.push(obj);
  }
  return { headers, rows };
}

/**
 * Reads a Request body with a strict streaming byte cap so oversized payloads cannot exhaust Worker memory (L4).
 */
export async function readCappedText(
  request: Request,
  maxBytes: number
): Promise<{ ok: true; text: string } | { ok: false; status: 413; error: string }> {
  const contentLengthHeader = request.headers.get("Content-Length");
  if (contentLengthHeader) {
    const declared = Number(contentLengthHeader);
    if (Number.isFinite(declared) && declared > maxBytes) {
      return { ok: false, status: 413, error: `Payload exceeds maximum size of ${maxBytes} bytes` };
    }
  }

  if (!request.body) {
    return { ok: true, text: "" };
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        totalBytes += value.byteLength;
        if (totalBytes > maxBytes) {
          await reader.cancel().catch(() => {});
          return {
            ok: false,
            status: 413,
            error: `Payload exceeds maximum size of ${maxBytes} bytes`,
          };
        }
        chunks.push(value);
      }
    }
  } finally {
    reader.releaseLock();
  }

  const merged = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { ok: true, text: new TextDecoder("utf-8", { fatal: false }).decode(merged) };
}

/**
 * Reads a CSV import payload (JSON `{ csv: string }` only; rejects multipart/raw oversized bodies — L4).
 */
export async function readCsvImportPayload(
  request: Request
): Promise<{ ok: true; text: string } | { ok: false; status: 400 | 413 | 415; error: string }> {
  const contentType = (request.headers.get("Content-Type") ?? "").toLowerCase();
  if (!contentType.startsWith("application/json")) {
    return {
      ok: false,
      status: 415,
      error: "CSV imports require Content-Type: application/json with a 'csv' string field",
    };
  }

  const rawRes = await readCappedText(request, Math.floor(MAX_CSV_IMPORT_BYTES * 1.5));
  if (!rawRes.ok) {
    return rawRes;
  }

  let csvText: string;
  try {
    const parsed = JSON.parse(rawRes.text) as { csv?: unknown };
    if (typeof parsed.csv !== "string") {
      return { ok: false, status: 400, error: "JSON payload must include a string 'csv' field" };
    }
    csvText = parsed.csv;
  } catch {
    return { ok: false, status: 400, error: "Invalid JSON payload" };
  }

  if (new TextEncoder().encode(csvText).byteLength > MAX_CSV_IMPORT_BYTES) {
    return { ok: false, status: 413, error: "CSV content exceeds 1 MiB maximum size" };
  }
  return { ok: true, text: csvText };
}

/**
 * Validates a real Gregorian calendar date in YYYY-MM-DD format (rejects e.g. 2026-99-99 or 2026-02-30 — L6).
 */
export function isValidCalendarDate(ymd: string): boolean {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(ymd);
  if (!match) return false;
  const year = Number(match[1]!);
  const month = Number(match[2]!);
  const day = Number(match[3]!);
  if (month < 1 || month > 12 || day < 1 || day > 31) return false;
  const dt = new Date(Date.UTC(year, month - 1, day));
  return (
    dt.getUTCFullYear() === year &&
    dt.getUTCMonth() === month - 1 &&
    dt.getUTCDate() === day
  );
}

/**
 * Exact decimal dollar string to integer cents parser (zero IEEE-754 floating-point drift).
 * Enforces proper thousands grouping (rejects malformed strings like "12,34" — L3).
 */
export function parseDollarsToCents(raw: string): number | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const match = /^(-?)\$?\s*(?:(\d{1,3}(?:,\d{3})+)|(\d+))(?:\.(\d{1,2}))?$/.exec(trimmed);
  if (!match) {
    return null;
  }
  const negative = match[1] === "-";
  const wholeStr = (match[2] ?? match[3]!).replace(/,/g, "");
  const whole = Number(wholeStr);
  const fracStr = (match[4] ?? "").padEnd(2, "0");
  const frac = Number(fracStr);
  const absCents = whole * 100 + frac;
  if (!Number.isSafeInteger(absCents)) {
    return null;
  }
  return negative ? (absCents === 0 ? 0 : -absCents) : absCents;
}

/**
 * Formats integer cents as a fixed 2-decimal dollar string (e.g. -150050 -> "-1500.50").
 */
export function formatCentsDecimal(cents: number): string {
  if (!Number.isSafeInteger(cents)) {
    throw new Error("Amount must be a safe integer number of cents");
  }
  const negative = cents < 0;
  const abs = Math.abs(cents);
  const whole = Math.floor(abs / 100);
  const rem = String(abs % 100).padStart(2, "0");
  return `${negative ? "-" : ""}${whole}.${rem}`;
}
