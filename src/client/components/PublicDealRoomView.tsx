import { useEffect, useRef, useState, type FormEvent } from "react";
import { ArrowLeft, Building2, CheckCircle2, ShieldCheck } from "lucide-react";
import { TurnstileWidget } from "../TurnstileWidget";
import { SafeHtmlView } from "./SafeHtmlView";

interface PublicDealRoomSummary {
  offering_id: string;
  offering_name: string;
  slug: string;
  asset_type: string | null;
  location: string | null;
  offering_status: string;
  target_raise_cents: number | null;
  headline: string;
  target_irr_bps: number | null;
  target_equity_multiple_bps: number | null;
  hold_period_months: number | null;
  minimum_investment_cents: number | null;
  funding_deadline: string | null;
  allow_soft_commitments: number;
  waitlist_enabled: number;
}

interface PublicDealRoomDetail extends PublicDealRoomSummary {
  summary_html: string;
}

function fmtUsd(cents: number | null | undefined): string {
  if (cents === null || cents === undefined) return "—";
  return `$${(cents / 100).toLocaleString(undefined, { maximumFractionDigits: 0 })}`;
}

export function PublicDealRoomView({
  initialSlug,
  turnstileSiteKey,
  onExitToLogin,
}: {
  initialSlug: string | null;
  turnstileSiteKey: string | null;
  onExitToLogin: () => void;
}) {
  const [slug, setSlug] = useState<string | null>(initialSlug);
  const [rooms, setRooms] = useState<PublicDealRoomSummary[]>([]);
  const [detail, setDetail] = useState<{
    dealRoom: PublicDealRoomDetail;
    tabs: Array<{ id: string; title: string; slug: string; body_html: string }>;
    gallery: Array<{ id: string; caption: string | null }>;
  } | null>(null);
  const [activeTabSlug, setActiveTabSlug] = useState<string>("overview");
  const tabEnteredAtRef = useRef<number>(Date.now());
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Public 506(c) interest / waitlist form
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [amountDollars, setAmountDollars] = useState("");
  const [accredited, setAccredited] = useState(false);
  const [notes, setNotes] = useState("");
  const [turnstileToken, setTurnstileToken] = useState("");
  const [tsReset, setTsReset] = useState(0);

  useEffect(() => {
    if (!slug) {
      fetch("/api/public/deal-rooms")
        .then((r) => (r.ok ? r.json() : { dealRooms: [] }))
        .then((d) => setRooms((d as { dealRooms: PublicDealRoomSummary[] }).dealRooms ?? []))
        .catch(() => {});
      return;
    }
    setError(null);
    fetch(`/api/public/deal-rooms/${encodeURIComponent(slug)}`)
      .then(async (r) => {
        if (!r.ok) throw new Error("Public 506(c) deal room not found");
        return (await r.json()) as {
          dealRoom: PublicDealRoomDetail;
          tabs: Array<{ id: string; title: string; slug: string; body_html: string }>;
          gallery: Array<{ id: string; caption: string | null }>;
        };
      })
      .then((d) => {
        setDetail(d);
        setActiveTabSlug("overview");
        tabEnteredAtRef.current = Date.now();
        void fetch(`/api/public/deal-rooms/${encodeURIComponent(slug)}/views`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ tabSlug: "overview", durationSeconds: 0 }),
        }).catch(() => {});
      })
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load deal room"));
  }, [slug]);

  function handleSelectTab(nextSlug: string) {
    if (nextSlug === activeTabSlug) return;
    const elapsedSec = Math.min(3600, Math.max(0, Math.round((Date.now() - tabEnteredAtRef.current) / 1000)));
    tabEnteredAtRef.current = Date.now();
    setActiveTabSlug(nextSlug);
    if (slug) {
      void fetch(`/api/public/deal-rooms/${encodeURIComponent(slug)}/views`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ tabSlug: nextSlug, durationSeconds: elapsedSec }),
      }).catch(() => {});
    }
  }

  async function handleSubmitInterest(e: FormEvent) {
    e.preventDefault();
    if (!slug) return;
    setError(null);
    setNotice(null);
    const cents = Math.round(Number(amountDollars) * 100);
    if (!Number.isFinite(cents) || cents < 100) {
      setError("Enter a valid dollar commitment amount.");
      return;
    }
    const res = await fetch(`/api/public/deal-rooms/${encodeURIComponent(slug)}/interest`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name,
        email,
        amountCents: cents,
        accreditedAttestation: accredited,
        notes: notes.trim() || null,
        turnstileToken: turnstileToken || undefined,
      }),
    });
    const data = (await res.json().catch(() => ({}))) as { error?: string; status?: string };
    setTsReset((c) => c + 1);
    setTurnstileToken("");
    if (!res.ok) {
      setError(data.error ?? "Submission failed");
      return;
    }
    setNotice(
      data.status === "waitlisted"
        ? "Added to the 506(c) waitlist. Our investor relations team will follow up regarding accreditation verification."
        : "Soft commitment recorded. Our team will contact you to verify accredited investor status."
    );
    setName("");
    setEmail("");
    setAmountDollars("");
    setNotes("");
    setAccredited(false);
  }

  if (!slug) {
    return (
      <section className="space-y-6">
        <div className="flex items-center justify-between">
          <div>
            <h1 className="flex items-center gap-2 text-xl font-bold text-white">
              <Building2 className="h-5 w-5 text-emerald-400" />
              Open Rule 506(c) Investment Offerings
            </h1>
            <p className="mt-1 text-xs text-slate-400">
              Available exclusively to verified accredited investors under SEC Regulation D Rule 506(c).
            </p>
          </div>
          <button
            type="button"
            onClick={onExitToLogin}
            className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800"
          >
            Investor Sign In
          </button>
        </div>
        {rooms.length === 0 ? (
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-8 text-center text-sm text-slate-400">
            No public 506(c) offerings are currently open. Existing investors can sign in to view private 506(b) offerings.
          </div>
        ) : (
          <div className="grid gap-4 md:grid-cols-2">
            {rooms.map((r) => (
              <div key={r.offering_id} className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-3">
                <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/15 px-2.5 py-0.5 text-[11px] font-medium text-emerald-300">
                  <ShieldCheck className="h-3 w-3" /> Rule 506(c) · {r.offering_status}
                </span>
                <h2 className="text-base font-semibold text-white">{r.offering_name}</h2>
                <p className="text-xs text-slate-300">{r.headline}</p>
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
                  onClick={() => {
                    window.history.pushState(null, "", `/deals/${encodeURIComponent(r.slug)}`);
                    setSlug(r.slug);
                  }}
                  className="rounded-lg bg-emerald-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
                >
                  View Deal Room
                </button>
              </div>
            ))}
          </div>
        )}
      </section>
    );
  }

  return (
    <section className="space-y-6">
      <div className="flex items-center justify-between">
        <button
          type="button"
          onClick={() => {
            window.history.pushState(null, "", "/deals");
            setSlug(null);
            setDetail(null);
          }}
          className="inline-flex items-center gap-1.5 text-xs text-slate-300 hover:text-white"
        >
          <ArrowLeft className="h-3.5 w-3.5" /> All 506(c) Offerings
        </button>
        <button
          type="button"
          onClick={onExitToLogin}
          className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800"
        >
          Investor Sign In
        </button>
      </div>

      {error && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-950/60 px-4 py-3 text-xs text-rose-200">
          {error}
        </div>
      )}
      {notice && (
        <div className="rounded-lg border border-emerald-500/40 bg-emerald-950/50 px-4 py-3 text-xs text-emerald-200">
          <CheckCircle2 className="mr-1.5 inline h-4 w-4" />
          {notice}
        </div>
      )}

      {detail && (
        <div className="grid gap-6 lg:grid-cols-3">
          <div className="space-y-5 lg:col-span-2">
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-6 space-y-4">
              <div>
                <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/15 px-2.5 py-0.5 text-[11px] font-medium text-emerald-300">
                  Rule 506(c) · Accredited Investors Only
                </span>
                <h1 className="mt-2 text-xl font-bold text-white">{detail.dealRoom.offering_name}</h1>
                <p className="mt-1 text-sm text-slate-300">{detail.dealRoom.headline}</p>
              </div>

              {detail.gallery.length > 0 && (
                <div className="grid gap-3 sm:grid-cols-2">
                  {detail.gallery.map((g) => (
                    <figure key={g.id} className="overflow-hidden rounded-lg border border-slate-800 bg-slate-950">
                      <img
                        src={`/api/public/deal-rooms/${encodeURIComponent(slug)}/gallery/${encodeURIComponent(g.id)}`}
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
                  onClick={() => handleSelectTab("overview")}
                  className={`rounded-lg px-3 py-1.5 text-xs font-medium ${
                    activeTabSlug === "overview"
                      ? "bg-emerald-500 text-slate-950"
                      : "bg-slate-800 text-slate-300 hover:bg-slate-700"
                  }`}
                >
                  Overview
                </button>
                {detail.tabs.map((t) => (
                  <button
                    key={t.id}
                    type="button"
                    onClick={() => handleSelectTab(t.slug)}
                    className={`rounded-lg px-3 py-1.5 text-xs font-medium ${
                      activeTabSlug === t.slug
                        ? "bg-emerald-500 text-slate-950"
                        : "bg-slate-800 text-slate-300 hover:bg-slate-700"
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
          </div>

          <form
            onSubmit={(e) => void handleSubmitInterest(e)}
            className="h-fit space-y-3 rounded-xl border border-slate-800 bg-slate-900/70 p-5 text-xs"
          >
            <h2 className="text-sm font-semibold text-white">Submit Soft Commitment / Waitlist</h2>
            <p className="text-slate-400">
              Minimum: <span className="font-mono text-white">{fmtUsd(detail.dealRoom.minimum_investment_cents)}</span>
            </p>
            <input
              type="text"
              required
              placeholder="Full Name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="w-full rounded border border-slate-700 bg-slate-950 px-3 py-2 text-white"
            />
            <input
              type="email"
              required
              placeholder="Email Address"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="w-full rounded border border-slate-700 bg-slate-950 px-3 py-2 text-white"
            />
            <input
              type="number"
              required
              min={100}
              placeholder="Soft Commitment Amount ($)"
              value={amountDollars}
              onChange={(e) => setAmountDollars(e.target.value)}
              className="w-full rounded border border-slate-700 bg-slate-950 px-3 py-2 text-white"
            />
            <textarea
              rows={2}
              placeholder="Optional notes or preferred investing entity"
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              className="w-full rounded border border-slate-700 bg-slate-950 px-3 py-2 text-white"
            />
            <label className="flex items-start gap-2 text-[11px] text-slate-300">
              <input
                type="checkbox"
                required
                checked={accredited}
                onChange={(e) => setAccredited(e.target.checked)}
                className="mt-0.5"
              />
              <span>I attest that I am an Accredited Investor under SEC Rule 501 and agree to 506(c) verification.</span>
            </label>
            {turnstileSiteKey && (
              <TurnstileWidget
                siteKey={turnstileSiteKey}
                action="deal_interest"
                resetSignal={tsReset}
                onToken={setTurnstileToken}
              />
            )}
            <button
              type="submit"
              className="w-full rounded-lg bg-emerald-500 px-4 py-2 font-semibold text-slate-950 hover:bg-emerald-400"
            >
              Submit Indication of Interest
            </button>
          </form>
        </div>
      )}
    </section>
  );
}
