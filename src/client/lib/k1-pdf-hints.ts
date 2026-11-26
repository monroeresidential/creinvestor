import * as pdfjsLib from "pdfjs-dist";
import pdfWorkerUrl from "pdfjs-dist/build/pdf.worker.min.mjs?url";
import { parseK1HintsFromText, type ExtractedK1Hints } from "@shared/k1-hints";

export { parseK1HintsFromText, type ExtractedK1Hints };

// Bundle PDF.js Web Worker strictly same-origin under `worker-src 'self' blob:` CSP (Plan v5 §3D).
pdfjsLib.GlobalWorkerOptions.workerSrc = pdfWorkerUrl;

const MAX_PAGES_TO_SCAN = 2;
const MAX_TEXT_CHARS = 32_768;

/**
 * Browser-side hardened `pdfjs-dist` text extraction (Plan v5 §3D):
 * - Runs in Web Worker (`pdfWorkerUrl`), zero `eval` (v5+ permanently disables eval),
 *   `disableFontFace: true` & `useSystemFonts: true` (strict `style-src 'self'` CSP).
 * - Never sends full PDFs or full TINs to the matching API.
 */
export async function extractK1HintsInBrowser(file: File): Promise<ExtractedK1Hints> {
  const bytes = new Uint8Array(await file.arrayBuffer());
  let loadingTask: pdfjsLib.PDFDocumentLoadingTask | null = null;

  try {
    loadingTask = pdfjsLib.getDocument({
      data: bytes,
      disableFontFace: true,
      useSystemFonts: true,
    });
    const pdfDoc = await loadingTask.promise;
    const pagesToScan = Math.min(pdfDoc.numPages, MAX_PAGES_TO_SCAN);
    const parts: string[] = [];
    let totalLen = 0;

    for (let pageIndex = 1; pageIndex <= pagesToScan; pageIndex++) {
      const page = await pdfDoc.getPage(pageIndex);
      const content = await page.getTextContent();
      for (const item of content.items) {
        if ("str" in item && typeof item.str === "string" && item.str.trim()) {
          parts.push(item.str);
          totalLen += item.str.length + 1;
          if (totalLen >= MAX_TEXT_CHARS) break;
        }
      }
      if (totalLen >= MAX_TEXT_CHARS) break;
    }

    return parseK1HintsFromText(parts.join(" "), file.name);
  } catch {
    // Fallback to filename-only hints if PDF is scanned/image-only
    return parseK1HintsFromText("", file.name);
  } finally {
    if (loadingTask) {
      await loadingTask.destroy().catch(() => {});
    }
  }
}
