import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Download, Eye, FileSpreadsheet, FileText, Mail, Printer, ShieldAlert } from "lucide-react";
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

interface PortalTaxDoc {
  id: string;
  category: string;
  title: string;
  filename: string;
  content_type: string;
  tax_year: number | null;
  profile_name: string | null;
  legal_name: string | null;
  offering_name: string | null;
  created_at: string;
}

interface PortalProfile {
  id: string;
  profile_name: string;
  legal_name: string;
  entity_type: string;
  tax_id_last4: string | null;
  access_level: string;
}

interface TaxExpectation {
  offering_id: string;
  offering_name: string;
  tax_year: number;
  expected_delivery_date: string | null;
  status: string;
  notes: string | null;
}

interface TaxRequest {
  id: string;
  profile_name: string;
  offering_name: string | null;
  tax_year: number;
  document_type: string;
  status: string;
  resolution_note: string | null;
  created_at: string;
}

interface FmvLetterData {
  generatedAt: string;
  asOfDate: string;
  firmName: string;
  canonicalDomain: string | null;
  contactEmail: string | null;
  profile: {
    id: string;
    profileName: string;
    legalName: string;
    entityType: string;
    maskedTaxId: string | null;
    contactName: string;
  };
  positions: Array<{
    holdingId: string;
    offeringName: string;
    offeringEntityName: string | null;
    committedCents: number | null;
    fundedCents: number;
    estimatedFmvCents: number;
    status: string;
  }>;
  totalCommittedCents: number | null;
  totalFundedCents: number;
  totalEstimatedFmvCents: number;
  disclaimer: string;
}

function formatUsd(cents: number): string {
  const whole = Math.floor(Math.abs(cents) / 100).toLocaleString("en-US");
  const rem = String(Math.abs(cents) % 100).padStart(2, "0");
  return `${cents < 0 ? "-" : ""}$${whole}.${rem}`;
}

export function InvestorPortal() {
  const [updates, setUpdates] = useState<PortalUpdate[]>([]);
  const [documents, setDocuments] = useState<PortalDoc[]>([]);
  const [taxDocs, setTaxDocs] = useState<PortalTaxDoc[]>([]);
  const [profiles, setProfiles] = useState<PortalProfile[]>([]);
  const [expectations, setExpectations] = useState<TaxExpectation[]>([]);
  const [taxRequests, setTaxRequests] = useState<TaxRequest[]>([]);
  const [stepUpValid, setStepUpValid] = useState(false);
  const [allowedStepUpMethods, setAllowedStepUpMethods] = useState<string[]>([]);

  const [previewDoc, setPreviewDoc] = useState<{ id: string; title: string } | null>(null);
  const [fmvLetter, setFmvLetter] = useState<FmvLetterData | null>(null);
  const [fmvProfileId, setFmvProfileId] = useState("");
  const [fmvAsOfDate, setFmvAsOfDate] = useState(`${new Date().getUTCFullYear() - 1}-12-31`);

  // Request tax document form
  const [reqProfileId, setReqProfileId] = useState("");
  const [reqTaxYear, setReqTaxYear] = useState(new Date().getUTCFullYear() - 1);
  const [reqDocType, setReqDocType] = useState<"tax_k1" | "tax_other" | "fmv_letter">("tax_k1");
  const [reqNotes, setReqNotes] = useState("");

  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    try {
      const [uRes, dRes, tRes] = await Promise.all([
        fetch("/api/portal/updates"),
        fetch("/api/portal/documents"),
        fetch("/api/portal/tax-documents"),
      ]);
      if (uRes.ok) {
        setUpdates(((await uRes.json()) as { updates: PortalUpdate[] }).updates);
      }
      if (dRes.ok) {
        setDocuments(((await dRes.json()) as { documents: PortalDoc[] }).documents);
      }
      if (tRes.ok) {
        const tData = (await tRes.json()) as {
          stepUpValid: boolean;
          allowedStepUpMethods: string[];
          profiles: PortalProfile[];
          documents: PortalTaxDoc[];
          expectations: TaxExpectation[];
          requests: TaxRequest[];
        };
        setStepUpValid(tData.stepUpValid);
        setAllowedStepUpMethods(tData.allowedStepUpMethods);
        setProfiles(tData.profiles);
        setTaxDocs(tData.documents);
        setExpectations(tData.expectations);
        setTaxRequests(tData.requests);
        if (tData.profiles[0]) {
          setReqProfileId((prev) => prev || tData.profiles[0]!.id);
          setFmvProfileId((prev) => prev || tData.profiles[0]!.id);
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load investor portal");
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  async function handleSubmitTaxRequest(e: FormEvent) {
    e.preventDefault();
    if (!reqProfileId) return;
    setError(null);
    setNotice(null);
    try {
      const res = await fetch("/api/portal/tax-requests", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          profileId: reqProfileId,
          taxYear: reqTaxYear,
          documentType: reqDocType,
          notes: reqNotes || null,
        }),
      });
      const data = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) throw new Error(data.error ?? "Failed to submit tax document request");
      setNotice("Submitted tax document request to the sponsor team.");
      setReqNotes("");
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to submit request");
    }
  }

  async function handleLoadFmvLetter(e: FormEvent) {
    e.preventDefault();
    if (!fmvProfileId) return;
    setError(null);
    try {
      const res = await fetch(
        `/api/portal/fmv-letter?profileId=${encodeURIComponent(
          fmvProfileId
        )}&asOfDate=${encodeURIComponent(fmvAsOfDate)}`
      );
      const data = (await res.json().catch(() => ({}))) as {
        error?: string;
        letter?: FmvLetterData;
      };
      if (!res.ok || !data.letter) {
        throw new Error(data.error ?? "Unable to generate FMV letter");
      }
      setFmvLetter(data.letter);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to generate FMV letter");
    }
  }

  return (
    <div className="space-y-8">
      {error && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-950/60 px-4 py-3 text-xs text-rose-200 print:hidden">
          {error}
        </div>
      )}
      {notice && (
        <div className="rounded-lg border border-emerald-500/40 bg-emerald-950/50 px-4 py-3 text-xs text-emerald-200 print:hidden">
          {notice}
        </div>
      )}

      {/* Investor Tax Center (K-1s, Expected Dates, Request Tax Docs, Printable FMV Letter) */}
      <section className="space-y-4 print:hidden">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <FileSpreadsheet className="h-4 w-4 text-emerald-400" />
            <h2 className="text-base font-semibold text-white">Tax Center &amp; Schedule K-1s</h2>
          </div>
          {!stepUpValid && (
            <span className="inline-flex items-center gap-1.5 rounded-full border border-amber-500/40 bg-amber-950/40 px-3 py-1 text-[11px] text-amber-200">
              <ShieldAlert className="h-3.5 w-3.5" />
              Complete step-up ({allowedStepUpMethods.join(" / ")}) in the top bar to download K-1s
            </span>
          )}
        </div>

        {taxDocs.length === 0 ? (
          <p className="rounded-xl border border-slate-800 bg-slate-900/50 p-5 text-xs text-slate-400">
            No tax documents have been uploaded yet.
          </p>
        ) : (
          <div className="divide-y divide-slate-800 rounded-xl border border-slate-800 bg-slate-900/60">
            {taxDocs.map((doc) => (
              <div
                key={doc.id}
                className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs"
              >
                <div>
                  <p className="font-medium text-white">
                    {doc.tax_year ? `${doc.tax_year} · ` : ""}
                    {doc.title}
                  </p>
                  <p className="text-slate-400">
                    {doc.legal_name ?? doc.profile_name}
                    {doc.offering_name ? ` · ${doc.offering_name}` : ""} · {doc.created_at.slice(0, 10)}
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  {doc.content_type === "application/pdf" && (
                    <button
                      type="button"
                      disabled={!stepUpValid}
                      onClick={() => setPreviewDoc({ id: doc.id, title: doc.title })}
                      className="inline-flex items-center gap-1 rounded-lg border border-slate-700 px-2.5 py-1 text-emerald-300 hover:bg-slate-800 disabled:opacity-40"
                    >
                      <Eye className="h-3.5 w-3.5" /> Preview
                    </button>
                  )}
                  <a
                    href={`/api/documents/${encodeURIComponent(doc.id)}/download`}
                    className={`inline-flex items-center gap-1 rounded-lg bg-emerald-500 px-2.5 py-1 font-medium text-slate-950 ${
                      stepUpValid ? "hover:bg-emerald-400" : "pointer-events-none opacity-40"
                    }`}
                  >
                    <Download className="h-3.5 w-3.5" /> Download
                  </a>
                </div>
              </div>
            ))}
          </div>
        )}

        {expectations.length > 0 && (
          <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 space-y-2 text-xs">
            <p className="font-semibold text-white">Expected K-1 Delivery Schedule</p>
            <div className="grid gap-2 sm:grid-cols-2">
              {expectations.map((ex) => (
                <div
                  key={`${ex.offering_id}-${ex.tax_year}`}
                  className="rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2"
                >
                  <p className="font-medium text-slate-200">
                    {ex.tax_year} · {ex.offering_name}
                  </p>
                  <p className="text-slate-400">
                    Target date: {ex.expected_delivery_date ?? "TBD"} · Status: {ex.status}
                  </p>
                </div>
              ))}
            </div>
          </div>
        )}

        {profiles.length > 0 && (
          <div className="grid gap-4 lg:grid-cols-2">
            {/* Request Tax Documents */}
            <form
              onSubmit={handleSubmitTaxRequest}
              className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-3 text-xs"
            >
              <p className="font-semibold text-white">Request Tax Documents</p>
              <div className="grid gap-2 sm:grid-cols-2">
                <select
                  value={reqProfileId}
                  onChange={(e) => setReqProfileId(e.target.value)}
                  className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
                >
                  {profiles.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.legal_name} ({p.access_level})
                    </option>
                  ))}
                </select>
                <input
                  type="number"
                  min={2000}
                  max={2100}
                  value={reqTaxYear}
                  onChange={(e) => setReqTaxYear(Number(e.target.value))}
                  className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
                />
              </div>
              <select
                value={reqDocType}
                onChange={(e) =>
                  setReqDocType(e.target.value as "tax_k1" | "tax_other" | "fmv_letter")
                }
                className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
              >
                <option value="tax_k1">Schedule K-1</option>
                <option value="tax_other">Other Tax Document</option>
                <option value="fmv_letter">Fair Market Value (FMV) Letter</option>
              </select>
              <input
                type="text"
                placeholder="Optional note for sponsor / CPA"
                value={reqNotes}
                onChange={(e) => setReqNotes(e.target.value)}
                className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
              />
              <button
                type="submit"
                className="rounded-lg bg-emerald-500 px-3 py-1.5 font-semibold text-slate-950 hover:bg-emerald-400"
              >
                Submit Tax Request
              </button>
              {taxRequests.length > 0 && (
                <div className="border-t border-slate-800 pt-2 space-y-1">
                  {taxRequests.slice(0, 4).map((r) => (
                    <p key={r.id} className="text-[11px] text-slate-400">
                      {r.tax_year} {r.document_type} ({r.profile_name}) —{" "}
                      <span className="text-slate-200">{r.status}</span>
                    </p>
                  ))}
                </div>
              )}
            </form>

            {/* Printable FMV Letter Generator */}
            <form
              onSubmit={handleLoadFmvLetter}
              className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-3 text-xs"
            >
              <p className="font-semibold text-white">Fair Market Value (FMV) Letter</p>
              <p className="text-slate-400">
                Generate a printable Fair Market Value statement for IRA custodians and CPAs.
              </p>
              <div className="grid gap-2 sm:grid-cols-2">
                <select
                  value={fmvProfileId}
                  onChange={(e) => setFmvProfileId(e.target.value)}
                  className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
                >
                  {profiles.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.legal_name}
                    </option>
                  ))}
                </select>
                <input
                  type="date"
                  value={fmvAsOfDate}
                  onChange={(e) => setFmvAsOfDate(e.target.value)}
                  className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
                />
              </div>
              <button
                type="submit"
                className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-1.5 font-semibold text-emerald-300 hover:bg-emerald-500/20"
              >
                <Printer className="h-3.5 w-3.5" /> Generate Printable FMV Letter
              </button>
            </form>
          </div>
        )}
      </section>

      {/* Printable FMV Letter Document View */}
      {fmvLetter && (
        <section className="rounded-xl border border-slate-700 bg-white p-6 text-slate-900 space-y-4 print:border-0 print:p-0">
          <div className="flex items-start justify-between border-b border-slate-300 pb-3">
            <div>
              <h3 className="text-lg font-bold text-slate-950">{fmvLetter.firmName}</h3>
              <p className="text-xs text-slate-600">
                Fair Market Value (FMV) Valuation Statement · As of {fmvLetter.asOfDate}
              </p>
            </div>
            <div className="flex items-center gap-2 print:hidden">
              <button
                type="button"
                onClick={() => window.print()}
                className="inline-flex items-center gap-1 rounded bg-slate-900 px-3 py-1.5 text-xs font-semibold text-white"
              >
                <Printer className="h-3.5 w-3.5" /> Print / Save PDF
              </button>
              <button
                type="button"
                onClick={() => setFmvLetter(null)}
                className="rounded border border-slate-300 px-2.5 py-1.5 text-xs text-slate-700"
              >
                Close
              </button>
            </div>
          </div>

          <div className="grid gap-2 text-xs sm:grid-cols-2">
            <div>
              <p className="font-semibold text-slate-700">Investor Entity</p>
              <p>{fmvLetter.profile.legalName}</p>
              <p className="text-slate-600">
                Type: {fmvLetter.profile.entityType}
                {fmvLetter.profile.maskedTaxId ? ` · Tax ID: ${fmvLetter.profile.maskedTaxId}` : ""}
              </p>
            </div>
            <div className="sm:text-right">
              <p className="font-semibold text-slate-700">Statement Date</p>
              <p>{fmvLetter.generatedAt.slice(0, 10)}</p>
              {fmvLetter.canonicalDomain && (
                <p className="text-slate-600">{fmvLetter.canonicalDomain}</p>
              )}
            </div>
          </div>

          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-slate-300 text-slate-600">
                <th className="py-2">Offering</th>
                {fmvLetter.totalCommittedCents !== null && (
                  <th className="py-2 text-right">Committed</th>
                )}
                <th className="py-2 text-right">Funded Capital (As Of)</th>
                <th className="py-2 text-right">Estimated FMV</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {fmvLetter.positions.map((pos) => (
                <tr key={pos.holdingId}>
                  <td className="py-2 font-medium">{pos.offeringName}</td>
                  {fmvLetter.totalCommittedCents !== null && (
                    <td className="py-2 text-right">
                      {pos.committedCents !== null ? formatUsd(pos.committedCents) : "—"}
                    </td>
                  )}
                  <td className="py-2 text-right">{formatUsd(pos.fundedCents)}</td>
                  <td className="py-2 text-right font-semibold">
                    {formatUsd(pos.estimatedFmvCents)}
                  </td>
                </tr>
              ))}
            </tbody>
            <tfoot>
              <tr className="border-t-2 border-slate-400 font-bold">
                <td className="py-2">Total</td>
                {fmvLetter.totalCommittedCents !== null && (
                  <td className="py-2 text-right">{formatUsd(fmvLetter.totalCommittedCents)}</td>
                )}
                <td className="py-2 text-right">{formatUsd(fmvLetter.totalFundedCents)}</td>
                <td className="py-2 text-right">{formatUsd(fmvLetter.totalEstimatedFmvCents)}</td>
              </tr>
            </tfoot>
          </table>

          <p className="text-[11px] text-slate-600">{fmvLetter.disclaimer}</p>
        </section>
      )}

      {/* Investor Updates */}
      <section className="space-y-4 print:hidden">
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

      {/* General Documents */}
      <section className="space-y-3 print:hidden">
        <div className="flex items-center gap-2">
          <FileText className="h-4 w-4 text-emerald-400" />
          <h2 className="text-base font-semibold text-white">Documents</h2>
        </div>
        {documents.length === 0 ? (
          <p className="rounded-xl border border-slate-800 bg-slate-900/50 p-6 text-xs text-slate-400">
            No documents available yet.
          </p>
        ) : (
          <div className="divide-y divide-slate-800 rounded-xl border border-slate-800 bg-slate-900/60">
            {documents.map((doc) => (
              <div
                key={doc.id}
                className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs"
              >
                <div>
                  <p className="font-medium text-white">{doc.title}</p>
                  <p className="text-slate-400">
                    {doc.category}
                    {doc.offering_name ? ` · ${doc.offering_name}` : ""} ·{" "}
                    {doc.created_at.slice(0, 10)}
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  {doc.content_type === "application/pdf" && (
                    <button
                      type="button"
                      onClick={() => setPreviewDoc({ id: doc.id, title: doc.title })}
                      className="inline-flex items-center gap-1 rounded-lg border border-slate-700 px-2.5 py-1 text-emerald-300 hover:bg-slate-800"
                    >
                      <Eye className="h-3.5 w-3.5" /> Preview
                    </button>
                  )}
                  <a
                    href={`/api/documents/${encodeURIComponent(doc.id)}/download`}
                    className="inline-flex items-center gap-1 rounded-lg bg-emerald-500 px-2.5 py-1 font-medium text-slate-950 hover:bg-emerald-400"
                  >
                    <Download className="h-3.5 w-3.5" /> Download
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
