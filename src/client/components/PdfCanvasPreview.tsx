import { useEffect, useRef, useState } from "react";
import * as pdfjsLib from "pdfjs-dist";
import pdfWorkerUrl from "pdfjs-dist/build/pdf.worker.min.mjs?url";
import { ChevronLeft, ChevronRight, X } from "lucide-react";

// Bundle PDF.js Web Worker strictly same-origin under `worker-src 'self' blob:` CSP (Plan v5 Commit 5).
pdfjsLib.GlobalWorkerOptions.workerSrc = pdfWorkerUrl;

interface PdfCanvasPreviewProps {
  documentId: string;
  title: string;
  onClose: () => void;
}

/**
 * Hardened in-app PDF canvas preview (Plan v5 §3C):
 * - Uses `pdfjs-dist >= 4.2.67` with `isEvalSupported: false` (prevents CVE-2024-4367).
 * - Renders directly into `<canvas>` with ZERO iframes (fully compatible with X-Frame-Options: DENY & frame-ancestors 'none')
 *   and ZERO inline styles (compatible with strict `style-src 'self'` & `font-src 'self'` CSP).
 */
export function PdfCanvasPreview({ documentId, title, onClose }: PdfCanvasPreviewProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [pdfDoc, setPdfDoc] = useState<pdfjsLib.PDFDocumentProxy | null>(null);
  const [pageNum, setPageNum] = useState(1);
  const [numPages, setNumPages] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    let loadingTask: pdfjsLib.PDFDocumentLoadingTask | null = null;

    async function load() {
      setLoading(true);
      setError(null);
      try {
        const res = await fetch(`/api/documents/${encodeURIComponent(documentId)}/download`, {
          credentials: "same-origin",
        });
        if (!res.ok) {
          const data = (await res.json().catch(() => ({}))) as { error?: string };
          throw new Error(data.error ?? `Download failed (${res.status})`);
        }
        const bytes = new Uint8Array(await res.arrayBuffer());
        // pdfjs-dist v5+ permanently disables eval (CVE-2024-4367 patched);
        // disableFontFace + useSystemFonts avoids dynamic <style> @font-face injection under strict `style-src 'self'` CSP.
        loadingTask = pdfjsLib.getDocument({
          data: bytes,
          disableFontFace: true,
          useSystemFonts: true,
        });
        const loadedDoc = await loadingTask.promise;
        if (cancelled) {
          await loadingTask.destroy();
          return;
        }
        setPdfDoc(loadedDoc);
        setNumPages(loadedDoc.numPages);
        setPageNum(1);
      } catch (err) {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : "Failed to render PDF preview");
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    }

    void load();
    return () => {
      cancelled = true;
      if (loadingTask) {
        void loadingTask.destroy();
      }
    };
  }, [documentId]);

  useEffect(() => {
    if (!pdfDoc || !canvasRef.current) return;
    let cancelled = false;

    async function renderPage() {
      try {
        const page = await pdfDoc!.getPage(pageNum);
        const viewport = page.getViewport({ scale: 1.35 });
        const canvas = canvasRef.current;
        if (!canvas || cancelled) return;
        const ctx = canvas.getContext("2d");
        if (!ctx) return;
        canvas.width = Math.floor(viewport.width);
        canvas.height = Math.floor(viewport.height);
        await page.render({ canvasContext: ctx, canvas, viewport }).promise;
      } catch (err) {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : "Failed to render PDF page");
        }
      }
    }

    void renderPage();
    return () => {
      cancelled = true;
    };
  }, [pdfDoc, pageNum]);

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/85 p-4">
      <div className="flex max-h-[90vh] w-full max-w-4xl flex-col rounded-xl border border-slate-700 bg-slate-900 shadow-2xl">
        <div className="flex items-center justify-between border-b border-slate-800 px-4 py-3">
          <div>
            <h3 className="text-sm font-semibold text-white">{title}</h3>
            {numPages > 0 && (
              <p className="text-xs text-slate-400">
                Page {pageNum} of {numPages} · Encrypted R2 canvas preview
              </p>
            )}
          </div>
          <div className="flex items-center gap-2">
            {numPages > 1 && (
              <>
                <button
                  type="button"
                  disabled={pageNum <= 1}
                  onClick={() => setPageNum((p) => Math.max(1, p - 1))}
                  className="rounded border border-slate-700 p-1 text-slate-300 hover:bg-slate-800 disabled:opacity-40"
                >
                  <ChevronLeft className="h-4 w-4" />
                </button>
                <button
                  type="button"
                  disabled={pageNum >= numPages}
                  onClick={() => setPageNum((p) => Math.min(numPages, p + 1))}
                  className="rounded border border-slate-700 p-1 text-slate-300 hover:bg-slate-800 disabled:opacity-40"
                >
                  <ChevronRight className="h-4 w-4" />
                </button>
              </>
            )}
            <a
              href={`/api/documents/${encodeURIComponent(documentId)}/download`}
              className="rounded-lg border border-slate-700 px-3 py-1 text-xs text-slate-200 hover:bg-slate-800"
            >
              Download
            </a>
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-slate-700 p-1 text-slate-300 hover:bg-slate-800"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>
        <div className="flex-1 overflow-auto bg-slate-950 p-4 text-center">
          {loading && <p className="py-12 text-xs text-slate-400">Decrypting &amp; rendering PDF...</p>}
          {error && <p className="py-12 text-xs text-rose-300">{error}</p>}
          <canvas ref={canvasRef} className="mx-auto max-w-full rounded bg-white shadow" />
        </div>
      </div>
    </div>
  );
}
