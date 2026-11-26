import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  Calculator,
  CheckCircle2,
  Download,
  KeyRound,
  Landmark,
  ShieldAlert,
  Trash2,
  Webhook,
} from "lucide-react";

interface OfferingOpt {
  id: string;
  name: string;
}

interface WaterfallModelRow {
  id: string;
  offering_id: string;
  offering_name: string;
  version: number;
  effective_from: string;
  mode: string;
}

interface WaterfallRunRow {
  id: string;
  offering_id: string;
  offering_name: string;
  model_version: number;
  model_mode: string;
  as_of_date: string;
  distributable_cents: number;
  total_lp_cents: number;
  total_gp_cents: number;
  status: string;
}

interface CapitalCallRow {
  id: string;
  offering_name: string;
  title: string;
  call_date: string;
  due_date: string;
  total_called_cents: number;
  total_funded_cents: number;
  status: string;
}

interface DistBatchRow {
  id: string;
  offering_name: string;
  effective_date: string;
  status: string;
  total_cents: number;
  released_cents: number;
  held_cents: number;
  held_item_count: number;
}

interface DistBatchItem {
  id: string;
  profile_name: string;
  payout_method: string;
  amount_cents: number;
  status: string;
  hold_reason: string | null;
}

interface McpTokenRow {
  id: string;
  name: string;
  token_prefix: string;
  scopes: string[];
  expires_at: string;
  revoked_at: string | null;
}

interface WebhookRow {
  id: string;
  name: string;
  target_url: string;
  events: string[];
  is_active: number;
}

function fmtUsd(cents: number): string {
  return `$${(cents / 100).toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
}

export function WaterfallsAndOpsPanel({
  userRole,
  stepUpValid,
  offerings,
}: {
  userRole: string;
  stepUpValid: boolean;
  offerings: OfferingOpt[];
}) {
  const isAdmin = userRole === "sponsor_admin";
  const [offeringId, setOfferingId] = useState(offerings[0]?.id ?? "");
  const [models, setModels] = useState<WaterfallModelRow[]>([]);
  const [runs, setRuns] = useState<WaterfallRunRow[]>([]);
  const [calls, setCalls] = useState<CapitalCallRow[]>([]);
  const [batches, setBatches] = useState<DistBatchRow[]>([]);
  const [selectedBatchId, setSelectedBatchId] = useState<string | null>(null);
  const [batchItems, setBatchItems] = useState<DistBatchItem[]>([]);
  const [mcpTokens, setMcpTokens] = useState<McpTokenRow[]>([]);
  const [webhooks, setWebhooks] = useState<WebhookRow[]>([]);
  const [createdSecretNotice, setCreatedSecretNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Forms
  const [wfMode, setWfMode] = useState<"european" | "american">("european");
  const [wfEffectiveFrom, setWfEffectiveFrom] = useState(() => new Date().toISOString().slice(0, 10));
  const [prefRatePct, setPrefRatePct] = useState("8");
  const [lpSplitPct, setLpSplitPct] = useState("80");
  const [selectedModelId, setSelectedModelId] = useState<string>("auto");
  const [runAsOfDate, setRunAsOfDate] = useState(() => new Date().toISOString().slice(0, 10));
  const [runAmountDollars, setRunAmountDollars] = useState("");
  const [callTitle, setCallTitle] = useState("");
  const [callDollars, setCallDollars] = useState("");
  const [mcpName, setMcpName] = useState("");
  const [mcpScopes, setMcpScopes] = useState<string[]>(["read:offerings"]);
  const [whName, setWhName] = useState("");
  const [whUrl, setWhUrl] = useState("");

  const loadAll = useCallback(async () => {
    const [modRes, rRes, cRes, bRes, wRes] = await Promise.all([
      fetch("/api/waterfalls/models"),
      fetch("/api/waterfalls/runs"),
      fetch("/api/capital-calls"),
      fetch("/api/distributions/batches"),
      isAdmin ? fetch("/api/webhooks") : Promise.resolve(null),
    ]);
    if (modRes.ok) setModels(((await modRes.json()) as { models: WaterfallModelRow[] }).models);
    if (rRes.ok) setRuns(((await rRes.json()) as { runs: WaterfallRunRow[] }).runs);
    if (cRes.ok) setCalls(((await cRes.json()) as { capitalCalls: CapitalCallRow[] }).capitalCalls);
    if (bRes.ok) setBatches(((await bRes.json()) as { batches: DistBatchRow[] }).batches);
    if (wRes && wRes.ok) setWebhooks(((await wRes.json()) as { webhooks: WebhookRow[] }).webhooks);
    if (isAdmin && stepUpValid) {
      const mRes = await fetch("/api/admin/mcp/tokens");
      if (mRes.ok) setMcpTokens(((await mRes.json()) as { tokens: McpTokenRow[] }).tokens);
    }
  }, [isAdmin, stepUpValid]);

  useEffect(() => {
    if (!offeringId && offerings[0]) setOfferingId(offerings[0].id);
  }, [offerings, offeringId]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  async function loadBatchItems(batchId: string) {
    setSelectedBatchId(batchId);
    const res = await fetch(`/api/distributions/batches/${encodeURIComponent(batchId)}`);
    if (res.ok) {
      setBatchItems(((await res.json()) as { items: DistBatchItem[] }).items);
    }
  }

  async function handleSaveModelVersion(e: FormEvent) {
    e.preventDefault();
    if (!offeringId) return;
    setError(null);
    setNotice(null);
    const lpBps = Math.round(Number(lpSplitPct) * 100);
    const gpBps = 10_000 - lpBps;
    const mRes = await fetch("/api/waterfalls/models", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        offeringId,
        effectiveFrom: wfEffectiveFrom,
        mode: wfMode,
        dayCount: "actual_365",
        compounding: "simple",
        tiers: [
          { type: "preferred_return", rateBps: Math.round(Number(prefRatePct) * 100), label: "Preferred Return" },
          { type: "return_of_capital", label: "Return of Capital" },
          { type: "residual_split", lpShareBps: lpBps, gpShareBps: gpBps, label: "Promote Split" },
        ],
      }),
    });
    const mData = (await mRes.json().catch(() => ({}))) as { id?: string; version?: number; error?: string };
    if (!mRes.ok || !mData.id) {
      setError(mData.error ?? "Failed to save waterfall model");
      return;
    }
    setNotice(`Saved waterfall model version v${mData.version ?? ""}.`);
    await loadAll();
  }

  async function handleCalculateRun(e: FormEvent) {
    e.preventDefault();
    if (!offeringId) return;
    setError(null);
    setNotice(null);
    const cents = Math.round(Number(runAmountDollars) * 100);
    if (!Number.isFinite(cents) || cents <= 0) {
      setError("Enter a positive distributable cash amount.");
      return;
    }
    const payload: Record<string, unknown> = {
      offeringId,
      asOfDate: runAsOfDate,
      distributableCents: cents,
    };
    if (selectedModelId !== "auto") {
      payload.waterfallModelId = selectedModelId;
    }
    const rRes = await fetch("/api/waterfalls/runs", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const rData = (await rRes.json().catch(() => ({}))) as { error?: string; modelVersion?: number };
    if (!rRes.ok) {
      setError(rData.error ?? "Failed to calculate waterfall run");
      return;
    }
    setNotice(`Draft waterfall run calculated using model v${rData.modelVersion ?? ""}.`);
    setRunAmountDollars("");
    await loadAll();
  }

  async function handleFinalizeRun(runId: string) {
    setError(null);
    const res = await fetch(`/api/waterfalls/runs/${encodeURIComponent(runId)}/finalize`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    });
    const d = (await res.json().catch(() => ({}))) as { error?: string };
    if (!res.ok) {
      setError(d.error ?? "Failed to finalize run");
      return;
    }
    setNotice("Waterfall run finalized immutably.");
    await loadAll();
  }

  async function handleCreateBatchFromRun(run: WaterfallRunRow) {
    setError(null);
    const res = await fetch("/api/distributions/batches", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        offeringId: run.offering_id,
        waterfallRunId: run.id,
        effectiveDate: run.as_of_date,
      }),
    });
    const d = (await res.json().catch(() => ({}))) as { error?: string };
    if (!res.ok) {
      setError(d.error ?? "Failed to create distribution batch");
      return;
    }
    setNotice("Draft distribution batch created from finalized waterfall.");
    await loadAll();
  }

  async function handleExecuteBatch(batchId: string) {
    setError(null);
    const res = await fetch(`/api/distributions/batches/${encodeURIComponent(batchId)}/execute`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    });
    const d = (await res.json().catch(() => ({}))) as {
      error?: string;
      releasedCount?: number;
      heldCount?: number;
    };
    if (!res.ok) {
      setError(d.error ?? "Batch execution failed");
      return;
    }
    setNotice(
      `Batch executed: ${d.releasedCount ?? 0} released, ${d.heldCount ?? 0} held by payout fraud controls.`
    );
    await loadAll();
    await loadBatchItems(batchId);
  }

  async function handleReleaseItem(batchId: string, itemId: string) {
    setError(null);
    const res = await fetch(
      `/api/distributions/batches/${encodeURIComponent(batchId)}/items/${encodeURIComponent(itemId)}/release`,
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({}) }
    );
    const d = (await res.json().catch(() => ({}))) as { error?: string };
    if (!res.ok) {
      setError(d.error ?? "Unable to release held item");
      return;
    }
    setNotice("Held distribution item released and posted to ledger.");
    await loadAll();
    await loadBatchItems(batchId);
  }

  async function handleIssueCall(e: FormEvent) {
    e.preventDefault();
    if (!offeringId) return;
    setError(null);
    const today = new Date().toISOString().slice(0, 10);
    const due = new Date(Date.now() + 14 * 86_400_000).toISOString().slice(0, 10);
    const res = await fetch("/api/capital-calls", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        offeringId,
        title: callTitle,
        callDate: today,
        dueDate: due,
        totalCalledCents: Math.round(Number(callDollars) * 100),
      }),
    });
    const d = (await res.json().catch(() => ({}))) as { error?: string };
    if (!res.ok) {
      setError(d.error ?? "Failed to issue capital call");
      return;
    }
    setCallTitle("");
    setCallDollars("");
    setNotice("Capital call issued pro-rata against unfunded commitments.");
    await loadAll();
  }

  function toggleMcpScope(scope: string) {
    setMcpScopes((prev) =>
      prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope]
    );
  }

  async function handleCreateMcpToken(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setCreatedSecretNotice(null);
    if (mcpScopes.length === 0) {
      setError("Select at least one read-only MCP scope.");
      return;
    }
    const res = await fetch("/api/admin/mcp/tokens", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: mcpName,
        scopes: mcpScopes,
        expiresInDays: 90,
      }),
    });
    const d = (await res.json().catch(() => ({}))) as { error?: string; token?: string };
    if (!res.ok || !d.token) {
      setError(d.error ?? "Failed to issue MCP token");
      return;
    }
    setCreatedSecretNotice(`Copy OAuth MCP Bearer token (shown once): ${d.token}`);
    setMcpName("");
    await loadAll();
  }

  async function handleRevokeMcpToken(id: string) {
    await fetch(`/api/admin/mcp/tokens/${encodeURIComponent(id)}`, { method: "DELETE" });
    await loadAll();
  }

  async function handleCreateWebhook(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setCreatedSecretNotice(null);
    const res = await fetch("/api/webhooks", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: whName,
        targetUrl: whUrl,
        events: ["capital_call.issued", "distribution.executed", "waterfall.finalized"],
      }),
    });
    const d = (await res.json().catch(() => ({}))) as { error?: string; signingSecret?: string };
    if (!res.ok || !d.signingSecret) {
      setError(d.error ?? "Failed to create webhook");
      return;
    }
    setCreatedSecretNotice(`Copy HMAC signing secret (shown once): ${d.signingSecret}`);
    setWhName("");
    setWhUrl("");
    await loadAll();
  }

  async function handleDeleteWebhook(id: string) {
    await fetch(`/api/webhooks/${encodeURIComponent(id)}`, { method: "DELETE" });
    await loadAll();
  }

  return (
    <div className="space-y-6 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="flex items-center gap-2 text-base font-semibold text-white">
          <Calculator className="h-4 w-4 text-emerald-400" />
          Waterfalls, Capital Calls, Distributions, MCP &amp; Webhooks
        </h2>
        <select
          value={offeringId}
          onChange={(e) => setOfferingId(e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-white"
        >
          {offerings.map((o) => (
            <option key={o.id} value={o.id}>
              {o.name}
            </option>
          ))}
        </select>
      </div>

      {error && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-950/60 px-4 py-3 text-rose-200">{error}</div>
      )}
      {notice && (
        <div className="rounded-lg border border-emerald-500/40 bg-emerald-950/50 px-4 py-3 text-emerald-200">
          {notice}
        </div>
      )}
      {createdSecretNotice && (
        <div className="rounded-lg border border-amber-500/40 bg-amber-950/60 px-4 py-3 font-mono text-amber-200">
          {createdSecretNotice}
        </div>
      )}

      <div className="grid gap-6 lg:grid-cols-2">
        {/* Waterfall Engine */}
        <section className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/60 p-5">
          <h3 className="font-semibold text-white">Multi-Tier Waterfall Engine (Integer-Cent)</h3>
          {isAdmin && (
            <div className="space-y-3">
              <form onSubmit={(e) => void handleSaveModelVersion(e)} className="grid grid-cols-2 gap-2 rounded border border-slate-800 bg-slate-950/40 p-3">
                <p className="col-span-2 text-[11px] font-medium text-slate-300">1. Save Versioned Waterfall Model</p>
                <select
                  value={wfMode}
                  onChange={(e) => setWfMode(e.target.value as "european" | "american")}
                  className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
                >
                  <option value="european">European (Whole-Fund)</option>
                  <option value="american">American (Per-Holding Tranche)</option>
                </select>
                <input
                  type="date"
                  value={wfEffectiveFrom}
                  onChange={(e) => setWfEffectiveFrom(e.target.value)}
                  className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
                />
                <input
                  type="number"
                  step="0.1"
                  placeholder="Pref Rate %"
                  value={prefRatePct}
                  onChange={(e) => setPrefRatePct(e.target.value)}
                  className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
                />
                <input
                  type="number"
                  placeholder="Residual LP %"
                  value={lpSplitPct}
                  onChange={(e) => setLpSplitPct(e.target.value)}
                  className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
                />
                <button
                  type="submit"
                  className="col-span-2 rounded-lg bg-slate-800 px-3 py-1.5 font-semibold text-emerald-300 hover:bg-slate-700"
                >
                  Save New Model Version
                </button>
              </form>

              <form onSubmit={(e) => void handleCalculateRun(e)} className="grid grid-cols-2 gap-2 rounded border border-slate-800 bg-slate-950/40 p-3">
                <p className="col-span-2 text-[11px] font-medium text-slate-300">2. Calculate Run Against Existing Model</p>
                <select
                  value={selectedModelId}
                  onChange={(e) => setSelectedModelId(e.target.value)}
                  className="col-span-2 rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
                >
                  <option value="auto">Auto (Latest Effective Model for As-Of Date)</option>
                  {models
                    .filter((m) => m.offering_id === offeringId)
                    .map((m) => (
                      <option key={m.id} value={m.id}>
                        v{m.version} ({m.mode}, effective {m.effective_from})
                      </option>
                    ))}
                </select>
                <input
                  type="date"
                  value={runAsOfDate}
                  onChange={(e) => setRunAsOfDate(e.target.value)}
                  className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
                />
                <input
                  type="number"
                  required
                  min={1}
                  placeholder="Distributable Cash ($)"
                  value={runAmountDollars}
                  onChange={(e) => setRunAmountDollars(e.target.value)}
                  className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
                />
                <button
                  type="submit"
                  className="col-span-2 rounded-lg bg-emerald-500 px-3 py-1.5 font-semibold text-slate-950 hover:bg-emerald-400"
                >
                  Calculate Waterfall Run
                </button>
              </form>
            </div>
          )}
          <div className="divide-y divide-slate-800 rounded border border-slate-800">
            {runs.length === 0 ? (
              <p className="p-3 text-slate-400">No waterfall runs yet.</p>
            ) : (
              runs.map((r) => (
                <div key={r.id} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2">
                  <div>
                    <p className="font-medium text-white">
                      {r.offering_name} (v{r.model_version} · {r.model_mode}) · {fmtUsd(r.distributable_cents)}
                    </p>
                    <p className="text-[11px] text-slate-400">
                      LP {fmtUsd(r.total_lp_cents)} / GP {fmtUsd(r.total_gp_cents)} · {r.status}
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    <a
                      href={`/api/waterfalls/runs/${encodeURIComponent(r.id)}/export.csv`}
                      className="inline-flex items-center gap-1 rounded bg-slate-800 px-2 py-1 text-slate-200"
                    >
                      <Download className="h-3 w-3" /> CPA CSV
                    </a>
                    {isAdmin && r.status === "draft" && (
                      <button
                        type="button"
                        disabled={!stepUpValid}
                        onClick={() => void handleFinalizeRun(r.id)}
                        className="rounded bg-emerald-500 px-2.5 py-1 font-semibold text-slate-950 disabled:opacity-40"
                      >
                        Finalize
                      </button>
                    )}
                    {isAdmin && r.status === "finalized" && (
                      <button
                        type="button"
                        onClick={() => void handleCreateBatchFromRun(r)}
                        className="rounded bg-slate-800 px-2.5 py-1 text-emerald-300"
                      >
                        Create Batch
                      </button>
                    )}
                  </div>
                </div>
              ))
            )}
          </div>
        </section>

        {/* Capital Calls & Distribution Batches (with Commit 7 Fraud Controls!) */}
        <section className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/60 p-5">
          <h3 className="flex items-center gap-2 font-semibold text-white">
            <Landmark className="h-4 w-4 text-emerald-400" />
            Capital Calls &amp; Fraud-Controlled Distribution Batches
          </h3>
          {isAdmin && (
            <form onSubmit={(e) => void handleIssueCall(e)} className="flex flex-wrap gap-2">
              <input
                type="text"
                required
                placeholder="Capital Call Title"
                value={callTitle}
                onChange={(e) => setCallTitle(e.target.value)}
                className="flex-1 rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
              />
              <input
                type="number"
                required
                min={1}
                placeholder="Call Amount ($)"
                value={callDollars}
                onChange={(e) => setCallDollars(e.target.value)}
                className="w-32 rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
              />
              <button
                type="submit"
                className="rounded-lg bg-slate-800 px-3 py-1.5 font-semibold text-emerald-300"
              >
                Issue Call
              </button>
            </form>
          )}
          <div className="space-y-1.5">
            {calls.map((c) => (
              <div key={c.id} className="flex items-center justify-between rounded bg-slate-950/60 px-3 py-1.5">
                <span className="text-white">
                  {c.title} ({c.offering_name}) · {fmtUsd(c.total_funded_cents)} / {fmtUsd(c.total_called_cents)}
                </span>
                <span className="text-slate-400">{c.status}</span>
              </div>
            ))}
          </div>

          <div className="space-y-2 border-t border-slate-800 pt-3">
            <p className="font-medium text-slate-200">Distribution Batches ({batches.length})</p>
            {batches.map((b) => (
              <div key={b.id} className="space-y-2 rounded border border-slate-800 bg-slate-950/60 p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <p className="font-medium text-white">
                      {b.offering_name} · {b.effective_date} · {fmtUsd(b.total_cents)}
                    </p>
                    <p className="text-[11px] text-slate-400">
                      Released {fmtUsd(b.released_cents)} · Held {fmtUsd(b.held_cents)} ({b.held_item_count} holds)
                    </p>
                  </div>
                  <div className="flex gap-1.5">
                    <button
                      type="button"
                      onClick={() => void loadBatchItems(b.id)}
                      className="rounded bg-slate-800 px-2 py-1 text-slate-200"
                    >
                      Inspect
                    </button>
                    {isAdmin && b.status === "draft" && (
                      <button
                        type="button"
                        disabled={!stepUpValid}
                        onClick={() => void handleExecuteBatch(b.id)}
                        className="rounded bg-emerald-500 px-2.5 py-1 font-semibold text-slate-950 disabled:opacity-40"
                      >
                        Execute Batch
                      </button>
                    )}
                  </div>
                </div>
                {selectedBatchId === b.id && batchItems.length > 0 && (
                  <div className="divide-y divide-slate-800 border-t border-slate-800 pt-2">
                    {batchItems.map((it) => (
                      <div key={it.id} className="flex items-center justify-between py-1.5">
                        <div>
                          <span className="text-white">{it.profile_name}</span> ({it.payout_method}) ·{" "}
                          <span className="font-mono text-emerald-300">{fmtUsd(it.amount_cents)}</span>
                          {it.status === "held_fraud_control" ? (
                            <p className="inline-flex items-center gap-1 pl-2 text-[11px] text-amber-300">
                              <ShieldAlert className="h-3 w-3" /> {it.hold_reason}
                            </p>
                          ) : (
                            <p className="inline-flex items-center gap-1 pl-2 text-[11px] text-emerald-400">
                              <CheckCircle2 className="h-3 w-3" /> {it.status}
                            </p>
                          )}
                        </div>
                        {isAdmin && it.status === "held_fraud_control" && (
                          <button
                            type="button"
                            disabled={!stepUpValid}
                            onClick={() => void handleReleaseItem(b.id, it.id)}
                            className="rounded bg-amber-500/20 px-2 py-1 text-[11px] text-amber-200 disabled:opacity-40"
                          >
                            Release Hold
                          </button>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </div>
        </section>

        {/* Read-Only OAuth MCP Tokens */}
        {isAdmin && (
          <section className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/60 p-5">
            <h3 className="flex items-center gap-2 font-semibold text-white">
              <KeyRound className="h-4 w-4 text-emerald-400" />
              Read-Only OAuth MCP Tokens (No TINs / Bank / Tax Docs)
            </h3>
            <form onSubmit={(e) => void handleCreateMcpToken(e)} className="space-y-2">
              <div className="flex gap-2">
                <input
                  type="text"
                  required
                  placeholder="Token Label (e.g. Portfolio Analyst Agent)"
                  value={mcpName}
                  onChange={(e) => setMcpName(e.target.value)}
                  className="flex-1 rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
                />
                <button
                  type="submit"
                  disabled={!stepUpValid || mcpScopes.length === 0}
                  className="rounded-lg bg-emerald-500 px-3 py-1.5 font-semibold text-slate-950 disabled:opacity-40"
                >
                  Issue Token
                </button>
              </div>
              <div className="flex flex-wrap gap-3 text-[11px] text-slate-300">
                {(["read:offerings", "read:crm_summary", "read:updates", "read:ledger_summary"] as const).map(
                  (scope) => (
                    <label key={scope} className="inline-flex items-center gap-1.5">
                      <input
                        type="checkbox"
                        checked={mcpScopes.includes(scope)}
                        onChange={() => toggleMcpScope(scope)}
                      />
                      <span className="font-mono">{scope}</span>
                    </label>
                  )
                )}
              </div>
            </form>
            <div className="space-y-1.5">
              {mcpTokens.map((t) => (
                <div key={t.id} className="flex items-center justify-between rounded bg-slate-950/60 px-3 py-1.5">
                  <span className="text-slate-200">
                    {t.name} (<span className="font-mono">{t.token_prefix}…</span>) ·{" "}
                    {t.revoked_at ? "Revoked" : `Expires ${t.expires_at.slice(0, 10)}`}
                  </span>
                  {!t.revoked_at && (
                    <button
                      type="button"
                      disabled={!stepUpValid}
                      onClick={() => void handleRevokeMcpToken(t.id)}
                      className="text-rose-400 hover:underline disabled:opacity-40"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  )}
                </div>
              ))}
            </div>
          </section>
        )}

        {/* Signed CRM Webhooks */}
        {isAdmin && (
          <section className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/60 p-5">
            <h3 className="flex items-center gap-2 font-semibold text-white">
              <Webhook className="h-4 w-4 text-emerald-400" />
              Signed CRM &amp; Ledger Webhooks (HMAC-SHA256, HTTPS-Only)
            </h3>
            <form onSubmit={(e) => void handleCreateWebhook(e)} className="grid grid-cols-2 gap-2">
              <input
                type="text"
                required
                placeholder="Webhook Name"
                value={whName}
                onChange={(e) => setWhName(e.target.value)}
                className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
              />
              <input
                type="url"
                required
                placeholder="https://hooks.example.com/cre"
                value={whUrl}
                onChange={(e) => setWhUrl(e.target.value)}
                className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
              />
              <button
                type="submit"
                disabled={!stepUpValid}
                className="col-span-2 rounded-lg bg-emerald-500 px-3 py-1.5 font-semibold text-slate-950 disabled:opacity-40"
              >
                Create Signed Webhook
              </button>
            </form>
            <div className="space-y-1.5">
              {webhooks.map((w) => (
                <div key={w.id} className="flex items-center justify-between rounded bg-slate-950/60 px-3 py-1.5">
                  <span className="truncate text-slate-200">
                    {w.name} — <span className="font-mono text-slate-400">{w.target_url}</span>
                  </span>
                  <button
                    type="button"
                    disabled={!stepUpValid}
                    onClick={() => void handleDeleteWebhook(w.id)}
                    className="text-rose-400 hover:underline disabled:opacity-40"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              ))}
            </div>
          </section>
        )}
      </div>
    </div>
  );
}
