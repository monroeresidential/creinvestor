import { useCallback, useEffect, useState, type FormEvent } from "react";
import { BarChart3, Building2, Eye, Image, Lock, Plus, ShieldCheck, Trash2, Users } from "lucide-react";

interface OfferingOption {
  id: string;
  name: string;
  slug: string;
  offering_rule?: string;
}

interface TagOption {
  id: string;
  name: string;
}

interface ContactOption {
  id: string;
  full_name: string;
  email: string;
}

interface DealRoomListItem {
  offering_id: string;
  offering_name: string;
  slug: string;
  offering_rule: string;
  visibility: string | null;
  is_published: number | null;
  headline: string | null;
  configured: number;
  active_commitment_count: number;
  active_commitment_cents: number;
  total_views: number;
}

interface DealRoomDetailResponse {
  offering: {
    id: string;
    name: string;
    slug: string;
    offering_rule: string;
    status: string;
    target_raise_cents: number | null;
  };
  dealRoom: {
    visibility: "private_506b" | "public_506c";
    is_published: number;
    headline: string;
    summary_html: string;
    target_irr_bps: number | null;
    target_equity_multiple_bps: number | null;
    hold_period_months: number | null;
    minimum_investment_cents: number | null;
    funding_deadline: string | null;
    allow_soft_commitments: number;
    waitlist_enabled: number;
    survey_question: string | null;
  } | null;
  tabs: Array<{ id: string; title: string; slug: string; body_html: string; sort_order: number }>;
  gallery: Array<{ id: string; document_id: string; caption: string | null; filename: string }>;
  dealRoomDocuments: Array<{
    id: string;
    document_id: string;
    title: string;
    filename: string;
    category: string;
  }>;
  accessGrants: Array<{
    id: string;
    contact_id: string | null;
    tag_id: string | null;
    contact_name: string | null;
    contact_email: string | null;
    tag_name: string | null;
  }>;
  offeringDocuments: Array<{
    id: string;
    title: string;
    filename: string;
    content_type: string;
  }>;
}

interface SoftCommitmentRow {
  id: string;
  prospect_name: string | null;
  prospect_email: string | null;
  contact_name: string | null;
  profile_name: string | null;
  amount_cents: number;
  status: string;
  source: string;
  notes: string | null;
  created_at: string;
}

interface InsightsResponse {
  views: {
    totalViews: number;
    uniqueAuthenticatedViewers: number;
    publicViews: number;
    totalDurationSeconds: number;
    byTab: Array<{ tab_slug: string; views: number; duration_seconds: number }>;
    recentVisits: Array<{
      id: string;
      tab_slug: string;
      duration_seconds: number;
      source: string;
      viewed_at: string;
      viewer_name: string | null;
      viewer_email: string | null;
    }>;
  };
  softCommitmentsByStatus: Array<{ status: string; count: number; total_cents: number }>;
  survey: {
    breakdown: Array<{ interest_level: string; count: number }>;
    responses: Array<{
      id: string;
      interest_level: string;
      feedback: string | null;
      investor_name: string;
      investor_email: string;
    }>;
  };
}

function fmtUsd(cents: number | null | undefined): string {
  if (cents === null || cents === undefined) return "—";
  return `$${(cents / 100).toLocaleString(undefined, { maximumFractionDigits: 0 })}`;
}

export function DealRoomsSponsorPanel({
  userRole,
  offerings,
  tags,
  contacts,
}: {
  userRole: string;
  offerings: OfferingOption[];
  tags: TagOption[];
  contacts: ContactOption[];
}) {
  const isAdmin = userRole === "sponsor_admin";
  const [rooms, setRooms] = useState<DealRoomListItem[]>([]);
  const [selectedOfferingId, setSelectedOfferingId] = useState<string>("");
  const [detail, setDetail] = useState<DealRoomDetailResponse | null>(null);
  const [commitments, setCommitments] = useState<SoftCommitmentRow[]>([]);
  const [insights, setInsights] = useState<InsightsResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Builder form state
  const [visibility, setVisibility] = useState<"private_506b" | "public_506c">("private_506b");
  const [isPublished, setIsPublished] = useState(false);
  const [headline, setHeadline] = useState("");
  const [summaryHtml, setSummaryHtml] = useState("");
  const [targetIrrPct, setTargetIrrPct] = useState("");
  const [targetEm, setTargetEm] = useState("");
  const [holdMonths, setHoldMonths] = useState("");
  const [minInvestDollars, setMinInvestDollars] = useState("");
  const [fundingDeadline, setFundingDeadline] = useState("");
  const [allowSoftCommitments, setAllowSoftCommitments] = useState(true);
  const [waitlistEnabled, setWaitlistEnabled] = useState(true);
  const [surveyQuestion, setSurveyQuestion] = useState("");

  // Sub-forms
  const [tabTitle, setTabTitle] = useState("");
  const [tabSlug, setTabSlug] = useState("");
  const [tabBodyHtml, setTabBodyHtml] = useState("");
  const [galleryDocId, setGalleryDocId] = useState("");
  const [galleryCaption, setGalleryCaption] = useState("");
  const [roomDocId, setRoomDocId] = useState("");
  const [grantContactId, setGrantContactId] = useState("");
  const [grantTagId, setGrantTagId] = useState("");

  const loadList = useCallback(async () => {
    const res = await fetch("/api/deal-rooms");
    if (res.ok) {
      const data = (await res.json()) as { dealRooms: DealRoomListItem[] };
      setRooms(data.dealRooms);
      if (!selectedOfferingId && data.dealRooms[0]) {
        setSelectedOfferingId(data.dealRooms[0].offering_id);
      }
    }
  }, [selectedOfferingId]);

  const loadSelected = useCallback(async (offeringId: string) => {
    if (!offeringId) return;
    setError(null);
    const [dRes, scRes, insRes] = await Promise.all([
      fetch(`/api/deal-rooms/${encodeURIComponent(offeringId)}`),
      fetch(`/api/deal-rooms/${encodeURIComponent(offeringId)}/soft-commitments`),
      fetch(`/api/deal-rooms/${encodeURIComponent(offeringId)}/insights`),
    ]);
    if (dRes.ok) {
      const d = (await dRes.json()) as DealRoomDetailResponse;
      setDetail(d);
      const r = d.dealRoom;
      setVisibility(r?.visibility ?? (d.offering.offering_rule === "506c" ? "public_506c" : "private_506b"));
      setIsPublished(r?.is_published === 1);
      setHeadline(r?.headline ?? d.offering.name);
      setSummaryHtml(r?.summary_html ?? "");
      setTargetIrrPct(r?.target_irr_bps != null ? (r.target_irr_bps / 100).toFixed(2) : "");
      setTargetEm(r?.target_equity_multiple_bps != null ? (r.target_equity_multiple_bps / 10000).toFixed(2) : "");
      setHoldMonths(r?.hold_period_months != null ? String(r.hold_period_months) : "");
      setMinInvestDollars(r?.minimum_investment_cents != null ? String(Math.round(r.minimum_investment_cents / 100)) : "");
      setFundingDeadline(r?.funding_deadline ?? "");
      setAllowSoftCommitments(r ? r.allow_soft_commitments === 1 : true);
      setWaitlistEnabled(r ? r.waitlist_enabled === 1 : true);
      setSurveyQuestion(r?.survey_question ?? "");
    }
    if (scRes.ok) {
      const sc = (await scRes.json()) as { softCommitments: SoftCommitmentRow[] };
      setCommitments(sc.softCommitments);
    }
    if (insRes.ok) {
      setInsights((await insRes.json()) as InsightsResponse);
    } else {
      setInsights(null);
    }
  }, []);

  useEffect(() => {
    void loadList();
  }, [loadList]);

  useEffect(() => {
    if (selectedOfferingId) void loadSelected(selectedOfferingId);
  }, [selectedOfferingId, loadSelected]);

  async function handleSaveRoom(e: FormEvent) {
    e.preventDefault();
    if (!selectedOfferingId) return;
    setError(null);
    setNotice(null);
    const res = await fetch(`/api/deal-rooms/${encodeURIComponent(selectedOfferingId)}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        visibility,
        isPublished,
        headline,
        summaryHtml,
        targetIrrBps: targetIrrPct ? Math.round(Number(targetIrrPct) * 100) : null,
        targetEquityMultipleBps: targetEm ? Math.round(Number(targetEm) * 10000) : null,
        holdPeriodMonths: holdMonths ? Number(holdMonths) : null,
        minimumInvestmentCents: minInvestDollars ? Math.round(Number(minInvestDollars) * 100) : null,
        fundingDeadline: fundingDeadline || null,
        allowSoftCommitments,
        waitlistEnabled,
        surveyQuestion: surveyQuestion.trim() || null,
      }),
    });
    const data = (await res.json().catch(() => ({}))) as { error?: string };
    if (!res.ok) {
      setError(data.error ?? "Failed to save deal room");
      return;
    }
    setNotice("Deal room configuration saved.");
    await Promise.all([loadList(), loadSelected(selectedOfferingId)]);
  }

  async function handleAddTab(e: FormEvent) {
    e.preventDefault();
    if (!selectedOfferingId) return;
    setError(null);
    const res = await fetch(`/api/deal-rooms/${encodeURIComponent(selectedOfferingId)}/tabs`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        title: tabTitle,
        slug: tabSlug || tabTitle.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, ""),
        bodyHtml: tabBodyHtml,
        sortOrder: detail?.tabs.length ?? 0,
      }),
    });
    const data = (await res.json().catch(() => ({}))) as { error?: string };
    if (!res.ok) {
      setError(data.error ?? "Failed to create custom tab");
      return;
    }
    setTabTitle("");
    setTabSlug("");
    setTabBodyHtml("");
    await loadSelected(selectedOfferingId);
  }

  async function handleDeleteTab(tabId: string) {
    if (!selectedOfferingId) return;
    await fetch(`/api/deal-rooms/${encodeURIComponent(selectedOfferingId)}/tabs/${encodeURIComponent(tabId)}`, {
      method: "DELETE",
    });
    await loadSelected(selectedOfferingId);
  }

  async function handleAttachGallery(e: FormEvent) {
    e.preventDefault();
    if (!selectedOfferingId || !galleryDocId) return;
    setError(null);
    const res = await fetch(`/api/deal-rooms/${encodeURIComponent(selectedOfferingId)}/gallery`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        documentId: galleryDocId,
        caption: galleryCaption.trim() || null,
        sortOrder: detail?.gallery.length ?? 0,
      }),
    });
    const data = (await res.json().catch(() => ({}))) as { error?: string };
    if (!res.ok) {
      setError(data.error ?? "Failed to attach gallery image");
      return;
    }
    setGalleryDocId("");
    setGalleryCaption("");
    await loadSelected(selectedOfferingId);
  }

  async function handleRemoveGallery(galleryId: string) {
    if (!selectedOfferingId) return;
    await fetch(
      `/api/deal-rooms/${encodeURIComponent(selectedOfferingId)}/gallery/${encodeURIComponent(galleryId)}`,
      { method: "DELETE" }
    );
    await loadSelected(selectedOfferingId);
  }

  async function handleAttachRoomDoc(e: FormEvent) {
    e.preventDefault();
    if (!selectedOfferingId || !roomDocId) return;
    setError(null);
    const res = await fetch(`/api/deal-rooms/${encodeURIComponent(selectedOfferingId)}/documents`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        documentId: roomDocId,
        sortOrder: detail?.dealRoomDocuments.length ?? 0,
      }),
    });
    const data = (await res.json().catch(() => ({}))) as { error?: string };
    if (!res.ok) {
      setError(data.error ?? "Failed to attach document to deal room");
      return;
    }
    setRoomDocId("");
    await loadSelected(selectedOfferingId);
  }

  async function handleDetachRoomDoc(docLinkId: string) {
    if (!selectedOfferingId) return;
    await fetch(
      `/api/deal-rooms/${encodeURIComponent(selectedOfferingId)}/documents/${encodeURIComponent(docLinkId)}`,
      { method: "DELETE" }
    );
    await loadSelected(selectedOfferingId);
  }

  async function handleGrantAccess(payload: { contactId?: string; tagId?: string }) {
    if (!selectedOfferingId) return;
    setError(null);
    const res = await fetch(`/api/deal-rooms/${encodeURIComponent(selectedOfferingId)}/access`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = (await res.json().catch(() => ({}))) as { error?: string };
    if (!res.ok) {
      setError(data.error ?? "Failed to grant access");
      return;
    }
    setGrantContactId("");
    setGrantTagId("");
    await loadSelected(selectedOfferingId);
  }

  async function handleRevokeAccess(accessId: string) {
    if (!selectedOfferingId) return;
    await fetch(
      `/api/deal-rooms/${encodeURIComponent(selectedOfferingId)}/access/${encodeURIComponent(accessId)}`,
      { method: "DELETE" }
    );
    await loadSelected(selectedOfferingId);
  }

  async function handleReviewCommitment(commitmentId: string, status: "approved" | "waitlisted" | "declined") {
    if (!selectedOfferingId) return;
    setError(null);
    const res = await fetch(
      `/api/deal-rooms/${encodeURIComponent(selectedOfferingId)}/soft-commitments/${encodeURIComponent(commitmentId)}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status }),
      }
    );
    if (!res.ok) {
      const d = (await res.json().catch(() => ({}))) as { error?: string };
      setError(d.error ?? "Failed to update commitment");
      return;
    }
    await Promise.all([loadList(), loadSelected(selectedOfferingId)]);
  }

  const imageDocs = (detail?.offeringDocuments ?? []).filter(
    (d) => d.content_type === "image/png" || d.content_type === "image/jpeg"
  );

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="flex items-center gap-2 text-base font-semibold text-white">
            <Building2 className="h-4 w-4 text-emerald-400" />
            Deal Rooms, Soft Commitments &amp; Offering Insights
          </h2>
          <p className="text-xs text-slate-400">
            Configure private 506(b) gated deal rooms or public 506(c) pages, manage custom tabs &amp;
            galleries, and track investor visits and commitments.
          </p>
        </div>
        <select
          value={selectedOfferingId}
          onChange={(e) => setSelectedOfferingId(e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
        >
          <option value="">Select offering...</option>
          {(rooms.length > 0 ? rooms : offerings.map((o) => ({ offering_id: o.id, offering_name: o.name, offering_rule: o.offering_rule ?? "506b", configured: 0, is_published: 0 }))).map(
            (r) => (
              <option key={r.offering_id} value={r.offering_id}>
                {r.offering_name} ({r.offering_rule}) {r.is_published === 1 ? "· Published" : "· Draft"}
              </option>
            )
          )}
        </select>
      </div>

      {error && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-950/60 px-4 py-3 text-xs text-rose-200">
          {error}
        </div>
      )}
      {notice && (
        <div className="rounded-lg border border-emerald-500/40 bg-emerald-950/50 px-4 py-3 text-xs text-emerald-200">
          {notice}
        </div>
      )}

      {detail && (
        <div className="grid gap-6 lg:grid-cols-2">
          {/* Builder Settings */}
          <form
            onSubmit={(e) => void handleSaveRoom(e)}
            className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/60 p-5 text-xs"
          >
            <div className="flex items-center justify-between">
              <h3 className="font-semibold text-white">Deal Room Configuration</h3>
              {detail.dealRoom?.visibility === "public_506c" && detail.dealRoom.is_published === 1 && (
                <a
                  href={`/deals/${encodeURIComponent(detail.offering.slug)}`}
                  className="text-emerald-400 hover:underline"
                >
                  Open Public 506(c) Page &rarr;
                </a>
              )}
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-slate-400">Visibility (Reg D)</label>
                <select
                  value={visibility}
                  onChange={(e) => setVisibility(e.target.value as "private_506b" | "public_506c")}
                  disabled={!isAdmin}
                  className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
                >
                  <option value="private_506b">Private 506(b) Gated</option>
                  <option value="public_506c" disabled={detail.offering.offering_rule !== "506c"}>
                    Public 506(c) Deal Page {detail.offering.offering_rule !== "506c" ? "(Requires 506c offering)" : ""}
                  </option>
                </select>
              </div>
              <div className="flex items-end gap-3 pb-1">
                <label className="inline-flex items-center gap-2 text-slate-200">
                  <input
                    type="checkbox"
                    checked={isPublished}
                    onChange={(e) => setIsPublished(e.target.checked)}
                    disabled={!isAdmin}
                  />
                  Published
                </label>
                <label className="inline-flex items-center gap-2 text-slate-200">
                  <input
                    type="checkbox"
                    checked={allowSoftCommitments}
                    onChange={(e) => setAllowSoftCommitments(e.target.checked)}
                    disabled={!isAdmin}
                  />
                  Soft Commits
                </label>
                <label className="inline-flex items-center gap-2 text-slate-200">
                  <input
                    type="checkbox"
                    checked={waitlistEnabled}
                    onChange={(e) => setWaitlistEnabled(e.target.checked)}
                    disabled={!isAdmin}
                  />
                  Waitlist
                </label>
              </div>
            </div>

            <input
              type="text"
              required
              disabled={!isAdmin}
              placeholder="Headline (e.g., 240-Unit Sunbelt Multifamily Value-Add)"
              value={headline}
              onChange={(e) => setHeadline(e.target.value)}
              className="w-full rounded border border-slate-700 bg-slate-950 px-3 py-1.5 text-white"
            />
            <textarea
              rows={4}
              disabled={!isAdmin}
              placeholder="Executive summary HTML (sanitized on save)"
              value={summaryHtml}
              onChange={(e) => setSummaryHtml(e.target.value)}
              className="w-full rounded border border-slate-700 bg-slate-950 px-3 py-1.5 text-white"
            />

            <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
              <input
                type="number"
                step="0.01"
                disabled={!isAdmin}
                placeholder="Target IRR %"
                value={targetIrrPct}
                onChange={(e) => setTargetIrrPct(e.target.value)}
                className="rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-white"
              />
              <input
                type="number"
                step="0.01"
                disabled={!isAdmin}
                placeholder="Target EM (x)"
                value={targetEm}
                onChange={(e) => setTargetEm(e.target.value)}
                className="rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-white"
              />
              <input
                type="number"
                disabled={!isAdmin}
                placeholder="Hold (months)"
                value={holdMonths}
                onChange={(e) => setHoldMonths(e.target.value)}
                className="rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-white"
              />
              <input
                type="number"
                disabled={!isAdmin}
                placeholder="Min Invest ($)"
                value={minInvestDollars}
                onChange={(e) => setMinInvestDollars(e.target.value)}
                className="rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-white"
              />
            </div>

            <div className="grid grid-cols-2 gap-2">
              <input
                type="date"
                disabled={!isAdmin}
                value={fundingDeadline}
                onChange={(e) => setFundingDeadline(e.target.value)}
                className="rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-white"
              />
              <input
                type="text"
                disabled={!isAdmin}
                placeholder="Optional LP interest survey question"
                value={surveyQuestion}
                onChange={(e) => setSurveyQuestion(e.target.value)}
                className="rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-white"
              />
            </div>

            {isAdmin && (
              <button
                type="submit"
                className="rounded-lg bg-emerald-500 px-4 py-2 font-semibold text-slate-950 hover:bg-emerald-400"
              >
                Save Deal Room
              </button>
            )}
          </form>

          {/* Offering Insights Summary */}
          <div className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/60 p-5 text-xs">
            <h3 className="flex items-center gap-2 font-semibold text-white">
              <BarChart3 className="h-4 w-4 text-emerald-400" />
              Offering Insights &amp; Visit History
            </h3>
            {!insights ? (
              <p className="text-slate-400">Save the deal room to enable Offering Insights tracking.</p>
            ) : (
              <>
                <div className="grid grid-cols-3 gap-2">
                  <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                    <p className="text-[10px] uppercase text-slate-400">Total Views</p>
                    <p className="mt-1 text-lg font-bold text-white">{insights.views.totalViews}</p>
                  </div>
                  <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                    <p className="text-[10px] uppercase text-slate-400">Unique LPs</p>
                    <p className="mt-1 text-lg font-bold text-emerald-300">
                      {insights.views.uniqueAuthenticatedViewers}
                    </p>
                  </div>
                  <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                    <p className="text-[10px] uppercase text-slate-400">Public 506(c)</p>
                    <p className="mt-1 text-lg font-bold text-slate-200">{insights.views.publicViews}</p>
                  </div>
                </div>
                <div className="max-h-44 overflow-y-auto rounded-lg border border-slate-800">
                  <table className="w-full text-left">
                    <thead className="bg-slate-950 text-[10px] uppercase text-slate-400">
                      <tr>
                        <th className="px-3 py-1.5">Viewer</th>
                        <th className="px-3 py-1.5">Tab</th>
                        <th className="px-3 py-1.5">Source</th>
                        <th className="px-3 py-1.5 text-right">Time</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800 text-[11px]">
                      {insights.views.recentVisits.length === 0 ? (
                        <tr>
                          <td colSpan={4} className="px-3 py-4 text-center text-slate-500">
                            No visits recorded yet.
                          </td>
                        </tr>
                      ) : (
                        insights.views.recentVisits.slice(0, 15).map((v) => (
                          <tr key={v.id}>
                            <td className="px-3 py-1.5 text-white">
                              {v.viewer_name ?? (v.source === "public_506c" ? "Public Visitor" : "Investor")}
                            </td>
                            <td className="px-3 py-1.5 text-slate-300">{v.tab_slug}</td>
                            <td className="px-3 py-1.5 text-slate-400">{v.source}</td>
                            <td className="px-3 py-1.5 text-right font-mono text-slate-400">
                              {v.viewed_at.slice(0, 16).replace("T", " ")}
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </>
            )}
          </div>

          {/* Custom Tabs + Gallery */}
          {detail.dealRoom && (
            <div className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/60 p-5 text-xs">
              <h3 className="flex items-center gap-2 font-semibold text-white">
                <Eye className="h-4 w-4 text-emerald-400" />
                Custom Tabs &amp; Encrypted Asset Gallery
              </h3>

              <div className="space-y-1.5">
                {detail.tabs.map((t) => (
                  <div
                    key={t.id}
                    className="flex items-center justify-between rounded border border-slate-800 bg-slate-950/60 px-3 py-2"
                  >
                    <span className="text-white">
                      {t.title} <span className="font-mono text-slate-400">({t.slug})</span>
                    </span>
                    {isAdmin && (
                      <button
                        type="button"
                        onClick={() => void handleDeleteTab(t.id)}
                        className="text-rose-400 hover:underline"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    )}
                  </div>
                ))}
              </div>

              {isAdmin && (
                <form onSubmit={(e) => void handleAddTab(e)} className="space-y-2 border-t border-slate-800 pt-3">
                  <div className="grid grid-cols-2 gap-2">
                    <input
                      type="text"
                      required
                      placeholder="Tab title (e.g., Market & Submarket)"
                      value={tabTitle}
                      onChange={(e) => setTabTitle(e.target.value)}
                      className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
                    />
                    <input
                      type="text"
                      placeholder="slug (optional)"
                      value={tabSlug}
                      onChange={(e) => setTabSlug(e.target.value)}
                      className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-white"
                    />
                  </div>
                  <textarea
                    rows={2}
                    placeholder="Tab body HTML (sanitized)"
                    value={tabBodyHtml}
                    onChange={(e) => setTabBodyHtml(e.target.value)}
                    className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
                  />
                  <button
                    type="submit"
                    className="inline-flex items-center gap-1 rounded bg-slate-800 px-3 py-1.5 font-medium text-emerald-300 hover:bg-slate-700"
                  >
                    <Plus className="h-3.5 w-3.5" /> Add Tab
                  </button>
                </form>
              )}

              <div className="space-y-2 border-t border-slate-800 pt-3">
                <p className="flex items-center gap-1.5 font-medium text-slate-200">
                  <Image className="h-3.5 w-3.5 text-emerald-400" /> Gallery Images ({detail.gallery.length})
                </p>
                {detail.gallery.map((g) => (
                  <div
                    key={g.id}
                    className="flex items-center justify-between rounded border border-slate-800 bg-slate-950/60 px-3 py-1.5"
                  >
                    <span className="text-slate-200">
                      {g.filename} {g.caption ? `— ${g.caption}` : ""}
                    </span>
                    {isAdmin && (
                      <button
                        type="button"
                        onClick={() => void handleRemoveGallery(g.id)}
                        className="text-rose-400 hover:underline"
                      >
                        Remove
                      </button>
                    )}
                  </div>
                ))}
                {isAdmin && (
                  <form onSubmit={(e) => void handleAttachGallery(e)} className="flex flex-wrap gap-2">
                    <select
                      value={galleryDocId}
                      onChange={(e) => setGalleryDocId(e.target.value)}
                      className="flex-1 rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-white"
                    >
                      <option value="">Attach offering PNG/JPEG...</option>
                      {imageDocs.map((d) => (
                        <option key={d.id} value={d.id}>
                          {d.title} ({d.filename})
                        </option>
                      ))}
                    </select>
                    <input
                      type="text"
                      placeholder="Caption"
                      value={galleryCaption}
                      onChange={(e) => setGalleryCaption(e.target.value)}
                      className="rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-white"
                    />
                    <button
                      type="submit"
                      disabled={!galleryDocId}
                      className="rounded bg-slate-800 px-3 py-1.5 text-emerald-300 disabled:opacity-40"
                    >
                      Attach
                    </button>
                  </form>
                )}
              </div>

              <div className="space-y-2 border-t border-slate-800 pt-3">
                <p className="font-medium text-slate-200">
                  Data Room Document Allowlist ({detail.dealRoomDocuments.length})
                </p>
                <p className="text-[11px] text-slate-400">
                  Only explicitly attached offering documents are visible to prospective deal-room viewers.
                </p>
                {detail.dealRoomDocuments.map((d) => (
                  <div
                    key={d.id}
                    className="flex items-center justify-between rounded border border-slate-800 bg-slate-950/60 px-3 py-1.5"
                  >
                    <span className="text-slate-200">
                      {d.title} <span className="text-slate-400">({d.category})</span>
                    </span>
                    {isAdmin && (
                      <button
                        type="button"
                        onClick={() => void handleDetachRoomDoc(d.id)}
                        className="text-rose-400 hover:underline"
                      >
                        Detach
                      </button>
                    )}
                  </div>
                ))}
                {isAdmin && (
                  <form onSubmit={(e) => void handleAttachRoomDoc(e)} className="flex flex-wrap gap-2">
                    <select
                      value={roomDocId}
                      onChange={(e) => setRoomDocId(e.target.value)}
                      className="flex-1 rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-white"
                    >
                      <option value="">Opt in offering document (e.g. OM)...</option>
                      {detail.offeringDocuments.map((d) => (
                        <option key={d.id} value={d.id}>
                          {d.title} ({d.filename})
                        </option>
                      ))}
                    </select>
                    <button
                      type="submit"
                      disabled={!roomDocId}
                      className="rounded bg-slate-800 px-3 py-1.5 text-emerald-300 disabled:opacity-40"
                    >
                      Attach Doc
                    </button>
                  </form>
                )}
              </div>
            </div>
          )}

          {/* 506(b) Access Control & Soft Commitments */}
          {detail.dealRoom && (
            <div className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/60 p-5 text-xs">
              <h3 className="flex items-center gap-2 font-semibold text-white">
                <Lock className="h-4 w-4 text-emerald-400" />
                506(b) Investor &amp; Tag Access Control
              </h3>
              <div className="space-y-1.5">
                {detail.accessGrants.length === 0 ? (
                  <p className="text-slate-400">
                    No explicit grants yet (existing offering holders automatically have access).
                  </p>
                ) : (
                  detail.accessGrants.map((a) => (
                    <div
                      key={a.id}
                      className="flex items-center justify-between rounded border border-slate-800 bg-slate-950/60 px-3 py-1.5"
                    >
                      <span className="text-slate-200">
                        {a.contact_name ? `Contact: ${a.contact_name} (${a.contact_email})` : `Tag: #${a.tag_name}`}
                      </span>
                      {isAdmin && (
                        <button
                          type="button"
                          onClick={() => void handleRevokeAccess(a.id)}
                          className="text-rose-400 hover:underline"
                        >
                          Revoke
                        </button>
                      )}
                    </div>
                  ))
                )}
              </div>
              {isAdmin && (
                <div className="grid grid-cols-2 gap-2">
                  <div className="flex gap-1">
                    <select
                      value={grantContactId}
                      onChange={(e) => setGrantContactId(e.target.value)}
                      className="w-full rounded border border-slate-700 bg-slate-950 px-2 py-1 text-white"
                    >
                      <option value="">Grant contact...</option>
                      {contacts.map((c) => (
                        <option key={c.id} value={c.id}>
                          {c.full_name}
                        </option>
                      ))}
                    </select>
                    <button
                      type="button"
                      disabled={!grantContactId}
                      onClick={() => void handleGrantAccess({ contactId: grantContactId })}
                      className="rounded bg-slate-800 px-2.5 text-emerald-300 disabled:opacity-40"
                    >
                      Add
                    </button>
                  </div>
                  <div className="flex gap-1">
                    <select
                      value={grantTagId}
                      onChange={(e) => setGrantTagId(e.target.value)}
                      className="w-full rounded border border-slate-700 bg-slate-950 px-2 py-1 text-white"
                    >
                      <option value="">Grant tag...</option>
                      {tags.map((t) => (
                        <option key={t.id} value={t.id}>
                          #{t.name}
                        </option>
                      ))}
                    </select>
                    <button
                      type="button"
                      disabled={!grantTagId}
                      onClick={() => void handleGrantAccess({ tagId: grantTagId })}
                      className="rounded bg-slate-800 px-2.5 text-emerald-300 disabled:opacity-40"
                    >
                      Add
                    </button>
                  </div>
                </div>
              )}

              <div className="space-y-2 border-t border-slate-800 pt-3">
                <h4 className="flex items-center gap-1.5 font-semibold text-white">
                  <Users className="h-3.5 w-3.5 text-emerald-400" />
                  Soft Commitments &amp; Waitlist ({commitments.length})
                </h4>
                {commitments.length === 0 ? (
                  <p className="text-slate-400">No soft commitments submitted yet.</p>
                ) : (
                  <div className="divide-y divide-slate-800 rounded border border-slate-800">
                    {commitments.map((sc) => (
                      <div key={sc.id} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2">
                        <div>
                          <p className="font-medium text-white">
                            {sc.contact_name ?? sc.prospect_name ?? "Investor"} ·{" "}
                            <span className="font-mono text-emerald-300">{fmtUsd(sc.amount_cents)}</span>
                          </p>
                          <p className="text-[11px] text-slate-400">
                            {sc.status} · {sc.source} {sc.profile_name ? `· ${sc.profile_name}` : ""}
                          </p>
                        </div>
                        {isAdmin && sc.status !== "withdrawn" && (
                          <div className="flex gap-1.5">
                            <button
                              type="button"
                              onClick={() => void handleReviewCommitment(sc.id, "approved")}
                              className="inline-flex items-center gap-1 rounded bg-emerald-500/20 px-2 py-1 text-[11px] text-emerald-300 hover:bg-emerald-500/30"
                            >
                              <ShieldCheck className="h-3 w-3" /> Approve
                            </button>
                            <button
                              type="button"
                              onClick={() => void handleReviewCommitment(sc.id, "waitlisted")}
                              className="rounded bg-amber-500/20 px-2 py-1 text-[11px] text-amber-300"
                            >
                              Waitlist
                            </button>
                            <button
                              type="button"
                              onClick={() => void handleReviewCommitment(sc.id, "declined")}
                              className="rounded bg-rose-500/20 px-2 py-1 text-[11px] text-rose-300"
                            >
                              Decline
                            </button>
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
