import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { ArrowLeft, Building2, Download, Eye, FileText, ShieldCheck, Trash2 } from "lucide-react";
import { SafeHtmlView } from "./SafeHtmlView";

interface PortalDealSummary {
  offering_id: string;
  offering_name: string;
  slug: string;
  asset_type: string | null;
  location: string | null;
  offering_status: string;
  offering_rule: string;
  visibility: string;
  headline: string;
  target_irr_bps: number | null;
  target_equity_multiple_bps: number | null;
  minimum_investment_cents: number | null;
  funding_deadline: string | null;
}

interface PortalDealDetailResponse {
  dealRoom: PortalDealSummary & {
    summary_html: string;
    allow_soft_commitments: number;
    waitlist_enabled: number;
    survey_question: string | null;
  };
  tabs: Array<{ id: string; title: string; slug: string; body_html: string }>;
  gallery: Array<{ id: string; caption: string | null }>;
  documents: Array<{ id: string; title: string; filename: string; content_type: string }>;
  mySoftCommitments: Array<{
    id: string;
    amount_cents: number;
    status: string;
    notes: string | null;
    created_at: string;
  }>;
  mySurvey: { interest_level: string; feedback: string | null } | null;
}

function fmtUsd(cents: number | null | undefined): string {
  if (cents === null || cents === undefined) return "—";
  return `$${(cents / 100).toLocaleString(undefined, { maximumFractionDigits: 0 })}`;
}

export function InvestorDealRoomsPanel({
  profiles,
  onPreviewPdf,
}: {
  profiles: Array<{ id: string; profile_name: string; access_level: string }>;
  onPreviewPdf: (doc: { id: string; title: string }) => void;
}) {
  const [rooms, setRooms] = useState<PortalDealSummary[]>([]);
  const [selectedSlug, setSelectedSlug] = useState<string | null>(null);
  const [detail, setDetail] = useState<PortalDealDetailResponse | null>(null);
  const [activeTabSlug, setActiveTabSlug] = useState("overview");
  const tabEnteredAtRef = useRef<number>(Date.now());
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [profileId, setProfileId] = useState("");
  const [amountDollars, setAmountDollars] = useState("");
  const [accreditedAttested, setAccreditedAttested] = useState(false);
  const [notes, setNotes] = useState("");
  const [interestLevel, setInterestLevel] = useState<"high" | "medium" | "low" | "pass">("high");
  const [surveyFeedback, setSurveyFeedback] = useState("");

  const loadList = useCallback(async () => {
    const res = await fetch("/api/portal/deal-rooms");
    if (res.ok) {
      const data = (await res.json()) as { dealRooms: PortalDealSummary[] };
      setRooms(data.dealRooms);
    }
  }, []);

  const loadDetail = useCallback(async (slug: string, options?: { recordView?: boolean }) => {
    setError(null);
    const res = await fetch(`/api/portal/deal-rooms/${encodeURIComponent(slug)}`);
    if (!res.ok) {
      setError("Deal room not found or access not granted.");
      return;
    }
    const data = (await res.json()) as PortalDealDetailResponse;
    setDetail(data);
    if (data.mySurvey) {
      setInterestLevel(data.mySurvey.interest_level as "high" | "medium" | "low" | "pass");
      setSurveyFeedback(data.mySurvey.feedback ?? "");
    }
    if (options?.recordView) {
      setActiveTabSlug("overview");
      tabEnteredAtRef.current = Date.now();
      void fetch(`/api/portal/deal-rooms/${encodeURIComponent(data.dealRoom.offering_id)}/views`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ tabSlug: "overview", durationSeconds: 0 }),
      }).catch(() => {});
    }
  }, []);

  useEffect(() => {
    void loadList();
  }, [loadList]);

  useEffect(() => {
    if (selectedSlug) void loadDetail(selectedSlug, { recordView: true });
  }, [selectedSlug, loadDetail]);

  function handleTabClick(nextSlug: string) {
    if (nextSlug === activeTabSlug) return;
    const elapsedSec = Math.min(3600, Math.max(0, Math.round((Date.now() - tabEnteredAtRef.current) / 1000)));
    tabEnteredAtRef.current = Date.now();
    setActiveTabSlug(nextSlug);
    if (detail) {
      void fetch(`/api/portal/deal-rooms/${encodeURIComponent(detail.dealRoom.offering_id)}/views`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ tabSlug: nextSlug, durationSeconds: elapsedSec }),
      }).catch(() => {});
    }
  }

  async function handleCommit(e: FormEvent) {
    e.preventDefault();
    if (!detail || !selectedSlug) return;
    setError(null);
    setNotice(null);
    if (!accreditedAttested) {
      setError("Please confirm the accredited investor / eligibility attestation before submitting.");
      return;
    }
    const amountCents = Math.round(Number(amountDollars) * 100);
    if (!Number.isFinite(amountCents) || amountCents < 100) {
      setError("Enter a valid dollar amount.");
      return;
    }
    const res = await fetch(
      `/api/portal/deal-rooms/${encodeURIComponent(detail.dealRoom.offering_id)}/soft-commitments`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          profileId: profileId || null,
          amountCents,
          accreditedAttestation: accreditedAttested,
          notes: notes.trim() || null,
        }),
      }
    );
    const data = (await res.json().catch(() => ({}))) as { error?: string; status?: string };
    if (!res.ok) {
      setError(data.error ?? "Failed to submit soft commitment");
      return;
    }
    setNotice(
      data.status === "waitlisted"
        ? "Your waitlist indication of interest was recorded."
        : "Your soft commitment was submitted for sponsor review."
    );
    setAmountDollars("");
    setNotes("");
    setAccreditedAttested(false);
    await loadDetail(selectedSlug, { recordView: false });
  }

  async function handleWithdraw(commitmentId: string) {
    if (!detail || !selectedSlug) return;
    await fetch(
      `/api/portal/deal-rooms/${encodeURIComponent(detail.dealRoom.offering_id)}/soft-commitments/${encodeURIComponent(commitmentId)}`,
      { method: "DELETE" }
    );
    await loadDetail(selectedSlug, { recordView: false });
  }

  async function handleSurvey(e: FormEvent) {
    e.preventDefault();
    if (!detail || !selectedSlug) return;
    setError(null);
    const res = await fetch(
      `/api/portal/deal-rooms/${encodeURIComponent(detail.dealRoom.offering_id)}/survey`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          interestLevel,
          feedback: surveyFeedback.trim() || null,
        }),
      }
    );
    if (res.ok) {
      setNotice("Deal interest feedback saved.");
      await loadDetail(selectedSlug, { recordView: false });
    }
  }

  const commitProfiles = profiles.filter((p) => p.access_level === "owner" || p.access_level === "co_signer");

  if (!selectedSlug || !detail) {
    return (
      <section className="space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="flex items-center gap-2 text-base font-semibold text-white">
            <Building2 className="h-4 w-4 text-emerald-400" />
            Available Offerings &amp; Deal Rooms
          </h2>
        </div>
        {error && (
          <div className="rounded-lg border border-rose-500/40 bg-rose-950/60 px-4 py-3 text-xs text-rose-200">
            {error}
          </div>
        )}
        {rooms.length === 0 ? (
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-6 text-xs text-slate-400">
            No open deal rooms are currently shared with your account.
          </div>
        ) : (
          <div className="grid gap-4 md:grid-cols-2">
            {rooms.map((r) => (
              <div key={r.offering_id} className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/60 p-5 text-xs">
                <div className="flex items-center justify-between">
                  <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/15 px-2.5 py-0.5 text-[11px] text-emerald-300">
                    <ShieldCheck className="h-3 w-3" /> {r.visibility === "public_506c" ? "Rule 506(c)" : "Private 506(b)"}
                  </span>
                  <span className="text-slate-400">{r.offering_status}</span>
                </div>
                <h3 className="text-sm font-semibold text-white">{r.offering_name}</h3>
                <p className="text-slate-300">{r.headline}</p>
                <div className="grid grid-cols-3 gap-2 text-[11px]">
                  <div className="rounded bg-slate-950/60 p-2">
                    <p className="text-slate-400">Target IRR</p>
                    <p className="font-mono text-white">
                      {r.target_irr_bps != null ? `${(r.target_irr_bps / 100).toFixed(1)}%` : "—"}
                    </p>
                  </div>
                  <div className="rounded bg-slate-950/60 p-2">
                    <p className="text-slate-400">Target EM</p>
                    <p className="font-mono text-white">
                      {r.target_equity_multiple_bps != null
                        ? `${(r.target_equity_multiple_bps / 10000).toFixed(2)}x`
                        : "—"}
                    </p>
                  </div>
                  <div className="rounded bg-slate-950/60 p-2">
                    <p className="text-slate-400">Minimum</p>
                    <p className="font-mono text-white">{fmtUsd(r.minimum_investment_cents)}</p>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => setSelectedSlug(r.slug)}
                  className="rounded-lg bg-emerald-500 px-3.5 py-1.5 font-semibold text-slate-950 hover:bg-emerald-400"
                >
                  Enter Deal Room
                </button>
              </div>
            ))}
          </div>
        )}
      </section>
    );
  }

  return (
    <section className="space-y-5 text-xs">
      <button
        type="button"
        onClick={() => {
          setSelectedSlug(null);
          setDetail(null);
        }}
        className="inline-flex items-center gap-1.5 text-slate-300 hover:text-white"
      >
        <ArrowLeft className="h-3.5 w-3.5" /> Back to Deal Rooms
      </button>

      {error && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-950/60 px-4 py-3 text-rose-200">{error}</div>
      )}
      {notice && (
        <div className="rounded-lg border border-emerald-500/40 bg-emerald-950/50 px-4 py-3 text-emerald-200">
          {notice}
        </div>
      )}

      <div className="grid gap-6 lg:grid-cols-3">
        <div className="space-y-4 lg:col-span-2">
          <div className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/60 p-5">
            <div>
              <h2 className="text-lg font-bold text-white">{detail.dealRoom.offering_name}</h2>
              <p className="mt-0.5 text-slate-300">{detail.dealRoom.headline}</p>
            </div>

            {detail.gallery.length > 0 && (
              <div className="grid gap-3 sm:grid-cols-2">
                {detail.gallery.map((g) => (
                  <figure key={g.id} className="overflow-hidden rounded-lg border border-slate-800 bg-slate-950">
                    <img
                      src={`/api/deal-rooms/${encodeURIComponent(detail.dealRoom.offering_id)}/gallery/${encodeURIComponent(g.id)}/image`}
                      alt={g.caption ?? detail.dealRoom.offering_name}
                      className="h-44 w-full object-cover"
                    />
                    {g.caption && (
                      <figcaption className="px-3 py-1.5 text-[11px] text-slate-400">{g.caption}</figcaption>
                    )}
                  </figure>
                ))}
              </div>
            )}

            <div className="flex flex-wrap gap-2 border-b border-slate-800 pb-2">
              <button
                type="button"
                onClick={() => handleTabClick("overview")}
                className={`rounded-lg px-3 py-1.5 font-medium ${
                  activeTabSlug === "overview" ? "bg-emerald-500 text-slate-950" : "bg-slate-800 text-slate-300"
                }`}
              >
                Overview
              </button>
              {detail.tabs.map((t) => (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => handleTabClick(t.slug)}
                  className={`rounded-lg px-3 py-1.5 font-medium ${
                    activeTabSlug === t.slug ? "bg-emerald-500 text-slate-950" : "bg-slate-800 text-slate-300"
                  }`}
                >
                  {t.title}
                </button>
              ))}
            </div>

            <SafeHtmlView
              html={
                activeTabSlug === "overview"
                  ? detail.dealRoom.summary_html
                  : (detail.tabs.find((t) => t.slug === activeTabSlug)?.body_html ?? "")
              }
            />
          </div>

          {detail.documents.length > 0 && (
            <div className="space-y-2 rounded-xl border border-slate-800 bg-slate-900/60 p-5">
              <h3 className="flex items-center gap-1.5 font-semibold text-white">
                <FileText className="h-4 w-4 text-emerald-400" /> Offering Data Room Documents
              </h3>
              <div className="divide-y divide-slate-800 rounded border border-slate-800">
                {detail.documents.map((doc) => (
                  <div key={doc.id} className="flex items-center justify-between gap-2 px-3 py-2">
                    <span className="text-white">{doc.title}</span>
                    <div className="flex items-center gap-2">
                      {doc.content_type === "application/pdf" && (
                        <button
                          type="button"
                          onClick={() => onPreviewPdf({ id: doc.id, title: doc.title })}
                          className="inline-flex items-center gap-1 rounded bg-slate-800 px-2 py-1 text-slate-200 hover:bg-slate-700"
                        >
                          <Eye className="h-3 w-3" /> Preview
                        </button>
                      )}
                      <a
                        href={`/api/documents/${encodeURIComponent(doc.id)}/download`}
                        className="inline-flex items-center gap-1 rounded bg-slate-800 px-2 py-1 text-emerald-300 hover:bg-slate-700"
                      >
                        <Download className="h-3 w-3" /> Download
                      </a>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        <div className="space-y-4">
          <form onSubmit={(e) => void handleCommit(e)} className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/60 p-5">
            <h3 className="font-semibold text-white">Submit Soft Commitment</h3>
            <p className="text-slate-400">
              Minimum: <span className="font-mono text-white">{fmtUsd(detail.dealRoom.minimum_investment_cents)}</span>
            </p>
            {commitProfiles.length > 0 && (
              <select
                value={profileId}
                onChange={(e) => setProfileId(e.target.value)}
                className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
              >
                <option value="">Select investing entity (optional)</option>
                {commitProfiles.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.profile_name}
                  </option>
                ))}
              </select>
            )}
            <input
              type="number"
              required
              min={100}
              placeholder="Amount ($)"
              value={amountDollars}
              onChange={(e) => setAmountDollars(e.target.value)}
              className="w-full rounded border border-slate-700 bg-slate-950 px-3 py-1.5 text-white"
            />
            <textarea
              rows={2}
              placeholder="Notes (optional)"
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              className="w-full rounded border border-slate-700 bg-slate-950 px-3 py-1.5 text-white"
            />
            <label className="flex items-start gap-2 text-[11px] text-slate-300">
              <input
                type="checkbox"
                required
                checked={accreditedAttested}
                onChange={(e) => setAccreditedAttested(e.target.checked)}
                className="mt-0.5"
              />
              <span>
                I attest that I am an Accredited Investor under SEC Rule 501 (or otherwise eligible for
                this offering) and understand this is a non-binding indication of interest.
              </span>
            </label>
            <button
              type="submit"
              className="w-full rounded-lg bg-emerald-500 px-3 py-2 font-semibold text-slate-950 hover:bg-emerald-400"
            >
              Submit Soft Commitment
            </button>

            {detail.mySoftCommitments.length > 0 && (
              <div className="space-y-1.5 border-t border-slate-800 pt-3">
                <p className="font-medium text-slate-300">Your Submissions</p>
                {detail.mySoftCommitments.map((sc) => (
                  <div key={sc.id} className="flex items-center justify-between rounded bg-slate-950/60 px-2.5 py-1.5">
                    <span>
                      <span className="font-mono text-emerald-300">{fmtUsd(sc.amount_cents)}</span> · {sc.status}
                    </span>
                    {(sc.status === "submitted" || sc.status === "waitlisted") && (
                      <button
                        type="button"
                        onClick={() => void handleWithdraw(sc.id)}
                        className="text-rose-400 hover:underline"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    )}
                  </div>
                ))}
              </div>
            )}
          </form>

          {detail.dealRoom.survey_question && (
            <form onSubmit={(e) => void handleSurvey(e)} className="space-y-2.5 rounded-xl border border-slate-800 bg-slate-900/60 p-5">
              <h3 className="font-semibold text-white">Deal Interest Survey</h3>
              <p className="text-slate-300">{detail.dealRoom.survey_question}</p>
              <select
                value={interestLevel}
                onChange={(e) => setInterestLevel(e.target.value as "high" | "medium" | "low" | "pass")}
                className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
              >
                <option value="high">High Interest</option>
                <option value="medium">Medium Interest</option>
                <option value="low">Low Interest</option>
                <option value="pass">Pass on This Deal</option>
              </select>
              <textarea
                rows={2}
                placeholder="Optional feedback for sponsor"
                value={surveyFeedback}
                onChange={(e) => setSurveyFeedback(e.target.value)}
                className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
              />
              <button
                type="submit"
                className="rounded-lg bg-slate-800 px-3 py-1.5 font-semibold text-emerald-300 hover:bg-slate-700"
              >
                Save Feedback
              </button>
            </form>
          )}
        </div>
      </div>
    </section>
  );
}
