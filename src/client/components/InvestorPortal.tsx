import { useEffect, useState } from "react";
import { Download, Eye, FileText, Mail } from "lucide-react";
import { PdfCanvasPreview } from "./PdfCanvasPreview";
import { SafeHtmlView } from "./SafeHtmlView";

interface AttachmentItem {
  id: string;
  title: string;
  filename: string;
  content_type: string;
  plaintext_size_bytes: number;
}

interface PortalUpdate {
  id: string;
  title: string;
  offering_name: string | null;
  body_html: string;
  published_at: string | null;
  attachments: AttachmentItem[];
  performanceSummary: {
    committedCents: number;
    fundedCents: number;
    holdingCount: number;
  } | null;
}

interface PortalDoc {
  id: string;
  category: string;
  title: string;
  filename: string;
  content_type: string;
  plaintext_size_bytes: number;
  offering_name: string | null;
  created_at: string;
}

function formatUsd(cents: number): string {
  const whole = Math.floor(Math.abs(cents) / 100).toLocaleString("en-US");
  const rem = String(Math.abs(cents) % 100).padStart(2, "0");
  return `${cents < 0 ? "-" : ""}$${whole}.${rem}`;
}

export function InvestorPortal() {
  const [updates, setUpdates] = useState<PortalUpdate[]>([]);
  const [documents, setDocuments] = useState<PortalDoc[]>([]);
  const [previewDoc, setPreviewDoc] = useState<{ id: string; title: string } | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    async function load() {
      try {
        const [uRes, dRes] = await Promise.all([
          fetch("/api/portal/updates"),
          fetch("/api/portal/documents"),
        ]);
        if (uRes.ok) {
          setUpdates(((await uRes.json()) as { updates: PortalUpdate[] }).updates);
        }
        if (dRes.ok) {
          setDocuments(((await dRes.json()) as { documents: PortalDoc[] }).documents);
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : "Failed to load investor portal");
      }
    }
    void load();
  }, []);

  return (
    <div className="space-y-8">
      {error && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-950/60 px-4 py-3 text-xs text-rose-200">
          {error}
        </div>
      )}

      <section className="space-y-4">
        <div className="flex items-center gap-2">
          <Mail className="h-4 w-4 text-emerald-400" />
          <h2 className="text-base font-semibold text-white">Investor Updates</h2>
        </div>

        {updates.length === 0 ? (
          <p className="rounded-xl border border-slate-800 bg-slate-900/50 p-6 text-xs text-slate-400">
            No published investor updates yet.
          </p>
        ) : (
          <div className="space-y-4">
            {updates.map((u) => (
              <article
                key={u.id}
                className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-3"
              >
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
                  <div>
                    <h3 className="text-sm font-semibold text-white">{u.title}</h3>
                    <p className="text-xs text-slate-400">
                      {u.offering_name ? `${u.offering_name} · ` : ""}
                      {u.published_at ? u.published_at.slice(0, 10) : ""}
                    </p>
                  </div>
                </div>

                {u.performanceSummary && (
                  <div className="rounded-lg border border-emerald-500/20 bg-emerald-500/5 px-3 py-2 text-xs text-emerald-200">
                    Your Position Summary: Committed {formatUsd(u.performanceSummary.committedCents)}{" "}
                    · Funded {formatUsd(u.performanceSummary.fundedCents)}
                  </div>
                )}

                <SafeHtmlView html={u.body_html} />

                {u.attachments.length > 0 && (
                  <div className="border-t border-slate-800 pt-3 space-y-2">
                    <p className="text-[11px] font-semibold uppercase tracking-wide text-slate-400">
                      Encrypted Attachments
                    </p>
                    <div className="flex flex-wrap gap-2">
                      {u.attachments.map((att) => (
                        <div
                          key={att.id}
                          className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs"
                        >
                          <span className="text-slate-200">{att.title}</span>
                          {att.content_type === "application/pdf" && (
                            <button
                              type="button"
                              onClick={() => setPreviewDoc({ id: att.id, title: att.title })}
                              className="text-emerald-400 hover:underline"
                            >
                              Preview
                            </button>
                          )}
                          <a
                            href={`/api/documents/${encodeURIComponent(att.id)}/download`}
                            className="text-slate-300 hover:text-white"
                          >
                            <Download className="h-3.5 w-3.5" />
                          </a>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </article>
            ))}
          </div>
        )}
      </section>

      <section className="space-y-3">
        <div className="flex items-center gap-2">
          <FileText className="h-4 w-4 text-emerald-400" />
          <h2 className="text-base font-semibold text-white">Documents</h2>
        </div>
        {documents.length === 0 ? (
          <p className="rounded-xl border border-slate-800 bg-slate-900/50 p-6 text-xs text-slate-400">
            No documents available yet.
          </p>
        ) : (
          <div className="space-y-2">
            {documents.map((d) => (
              <div
                key={d.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-800 bg-slate-900/60 px-4 py-3 text-xs"
              >
                <div>
                  <p className="font-medium text-white">{d.title}</p>
                  <p className="text-slate-400">
                    {d.offering_name ? `${d.offering_name} · ` : ""}
                    {d.filename}
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  {d.content_type === "application/pdf" && (
                    <button
                      type="button"
                      onClick={() => setPreviewDoc({ id: d.id, title: d.title })}
                      className="inline-flex items-center gap-1 rounded border border-slate-700 px-2.5 py-1 text-emerald-300 hover:bg-slate-800"
                    >
                      <Eye className="h-3 w-3" /> Preview
                    </button>
                  )}
                  <a
                    href={`/api/documents/${encodeURIComponent(d.id)}/download`}
                    className="inline-flex items-center gap-1 rounded border border-slate-700 px-2.5 py-1 text-slate-200 hover:bg-slate-800"
                  >
                    <Download className="h-3 w-3" /> Download
                  </a>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      {previewDoc && (
        <PdfCanvasPreview
          documentId={previewDoc.id}
          title={previewDoc.title}
          onClose={() => setPreviewDoc(null)}
        />
      )}
    </div>
  );
}
