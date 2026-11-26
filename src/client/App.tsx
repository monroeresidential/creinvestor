import { useEffect, useState } from "react";
import { Building2, Lock, Mail, ShieldCheck, Users } from "lucide-react";

interface HealthResponse {
  status: string;
  app: string;
  database: string;
  schemaVersion?: string;
}

export function App() {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    fetch("/api/health")
      .then(async (res) => {
        if (!res.ok) {
          throw new Error(`Health check returned ${res.status}`);
        }
        return (await res.json()) as HealthResponse;
      })
      .then((data) => {
        if (active) setHealth(data);
      })
      .catch((err: unknown) => {
        if (active) {
          setError(err instanceof Error ? err.message : "Unable to reach API");
        }
      });
    return () => {
      active = false;
    };
  }, []);

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="border-b border-slate-800/80 bg-slate-950/90">
        <div className="mx-auto flex max-w-5xl items-center justify-between px-6 py-4">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-emerald-500/15 text-emerald-400 ring-1 ring-emerald-500/30">
              <Building2 className="h-5 w-5" />
            </div>
            <div>
              <p className="text-sm font-semibold tracking-tight text-white">CREInvestor</p>
              <p className="text-xs text-slate-400">Single-Tenant Sponsor &amp; Investor Platform</p>
            </div>
          </div>
          <div className="flex items-center gap-2 rounded-full border border-slate-800 bg-slate-900 px-3 py-1 text-xs">
            <span
              className={`h-2 w-2 rounded-full ${
                health?.status === "ok"
                  ? "bg-emerald-400"
                  : error
                    ? "bg-rose-400"
                    : "bg-amber-400"
              }`}
            />
            <span className="text-slate-300">
              {health?.status === "ok"
                ? `Cloudflare Runtime Ready (${health.schemaVersion ?? "v1"})`
                : error
                  ? "Runtime Degraded"
                  : "Checking Runtime..."}
            </span>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-5xl px-6 py-16">
        <div className="max-w-2xl">
          <p className="text-xs font-medium uppercase tracking-widest text-emerald-400">
            Built on Cloudflare Workers · D1 · R2 · Queues · Email Service
          </p>
          <h1 className="mt-3 text-4xl font-semibold tracking-tight text-white">
            Investor CRM, Fund Updates &amp; Encrypted K-1 Delivery
          </h1>
          <p className="mt-4 text-base leading-relaxed text-slate-400">
            Self-hosted, single-tenant investor portal designed for real estate sponsors. Every
            instance runs on your own Cloudflare account, custom domain, and encryption keys.
          </p>
        </div>

        <div className="mt-12 grid gap-5 sm:grid-cols-3">
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
            <Users className="h-5 w-5 text-emerald-400" />
            <h2 className="mt-3 text-sm font-semibold text-white">Investor CRM</h2>
            <p className="mt-1.5 text-sm text-slate-400">
              Multi-entity profiles, accreditation tracking, pipelines, tasks, and full activity
              timelines.
            </p>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
            <Mail className="h-5 w-5 text-emerald-400" />
            <h2 className="mt-3 text-sm font-semibold text-white">Investor Updates</h2>
            <p className="mt-1.5 text-sm text-slate-400">
              Native Cloudflare Email Service delivery with Queues fan-out, retries, and clean LP
              archives.
            </p>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
            <Lock className="h-5 w-5 text-emerald-400" />
            <h2 className="mt-3 text-sm font-semibold text-white">Encrypted R2 Tax Vault</h2>
            <p className="mt-1.5 text-sm text-slate-400">
              Chunked AES-256-GCM envelope encryption for K-1s and tax returns with step-up auth
              and hash-chained audit logs.
            </p>
          </div>
        </div>

        <div className="mt-10 flex items-center gap-3 rounded-xl border border-emerald-500/20 bg-emerald-500/5 px-5 py-4 text-sm text-slate-300">
          <ShieldCheck className="h-5 w-5 shrink-0 text-emerald-400" />
          <p>
            Foundation scaffold active. Encryption core, setup wizard, CRM, updates, and encrypted
            K-1 vault are rolled out incrementally with security review at every commit.
          </p>
        </div>
      </main>
    </div>
  );
}
