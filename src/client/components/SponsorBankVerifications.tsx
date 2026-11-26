import { useCallback, useEffect, useState } from "react";
import { CheckCircle2, Landmark, ShieldAlert } from "lucide-react";

interface BankAccountItem {
  id: string;
  profileId: string;
  profileName: string;
  bankName: string;
  accountHolderName: string;
  accountType: string;
  routingLast4: string;
  accountLast4: string;
  status: string;
  enteredByName: string | null;
  enteredByRole: string;
  requiresDualControl: boolean;
  verifiedAt: string | null;
  verifiedByName: string | null;
  coolingOffUntil: string;
  version: number;
  payoutEligible: boolean;
  payoutHoldReason: string | null;
  updatedAt: string;
}

interface ProfileAddressHold {
  id: string;
  profile_name: string;
  distribution_preference: string;
  payout_address_cooling_off_until: string | null;
  check_payout_eligible: boolean;
  check_payout_hold_reason: string | null;
}

export function SponsorBankVerifications({
  userRole,
  stepUpValid,
}: {
  userRole: string;
  stepUpValid: boolean;
}) {
  const [accounts, setAccounts] = useState<BankAccountItem[]>([]);
  const [addressHolds, setAddressHolds] = useState<ProfileAddressHold[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const [bankRes, profRes] = await Promise.all([
        fetch("/api/bank-accounts"),
        fetch("/api/crm/profiles"),
      ]);
      if (bankRes.ok) {
        const data = (await bankRes.json()) as { bankAccounts: BankAccountItem[] };
        setAccounts(data.bankAccounts.filter((b) => b.status === "active"));
      }
      if (profRes.ok) {
        const data = (await profRes.json()) as { profiles: ProfileAddressHold[] };
        setAddressHolds(data.profiles.filter((p) => !p.check_payout_eligible));
      }
    } catch {
      // ignore
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function handleVerify(b: BankAccountItem) {
    setError(null);
    setNotice(null);
    try {
      // H1: Bind verification strictly to the exact version, updatedAt & accountLast4 reviewed on screen!
      const res = await fetch(`/api/bank-accounts/${encodeURIComponent(b.id)}/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          expectedVersion: b.version,
          expectedUpdatedAt: b.updatedAt,
          expectedAccountLast4: b.accountLast4,
        }),
      });
      const data = (await res.json().catch(() => ({}))) as { error?: string; payoutHoldReason?: string };
      if (!res.ok) throw new Error(data.error ?? "Bank verification failed");
      setNotice(
        data.payoutHoldReason
          ? `Bank account verified. Note: ${data.payoutHoldReason}`
          : "Bank account verified and eligible for payouts."
      );
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Bank verification failed");
    }
  }

  return (
    <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-3">
      <div className="flex items-center justify-between gap-2">
        <h3 className="flex items-center gap-2 text-sm font-semibold text-white">
          <Landmark className="h-4 w-4 text-emerald-400" />
          Payout Bank Verifications &amp; Cooling-Off Controls
        </h3>
        <span className="text-[11px] text-slate-400">
          Dual-control enforced on staff entries · Payouts held during cooling-off
        </span>
      </div>
      {error && (
        <div className="rounded border border-rose-500/40 bg-rose-950/60 px-3 py-2 text-xs text-rose-200">
          {error}
        </div>
      )}
      {notice && (
        <div className="rounded border border-emerald-500/40 bg-emerald-950/50 px-3 py-2 text-xs text-emerald-200">
          {notice}
        </div>
      )}
      {accounts.length === 0 ? (
        <p className="text-xs text-slate-400">No active investor bank accounts on file yet.</p>
      ) : (
        <div className="divide-y divide-slate-800 rounded-lg border border-slate-800 text-xs">
          {accounts.map((b) => (
            <div key={b.id} className="flex flex-wrap items-center justify-between gap-3 px-4 py-2.5">
              <div className="space-y-0.5">
                <p className="font-medium text-white">
                  {b.profileName} · {b.bankName} ({b.accountType} ••{b.accountLast4} / Routing ••
                  {b.routingLast4})
                </p>
                <p className="text-[11px] text-slate-400">
                  Entered by {b.enteredByName ?? b.enteredByRole}
                  {b.requiresDualControl ? " (Dual control required)" : ""} · Cooling-off until{" "}
                  {b.coolingOffUntil.slice(0, 16).replace("T", " ")} UTC
                </p>
                {b.payoutEligible ? (
                  <p className="inline-flex items-center gap-1 text-[11px] text-emerald-400">
                    <CheckCircle2 className="h-3 w-3" /> Payout eligible
                  </p>
                ) : (
                  <p className="inline-flex items-center gap-1 text-[11px] text-amber-300">
                    <ShieldAlert className="h-3 w-3" /> Hold: {b.payoutHoldReason}
                  </p>
                )}
              </div>
              {userRole === "sponsor_admin" && !b.verifiedAt && (
                <button
                  type="button"
                  disabled={!stepUpValid}
                  onClick={() => void handleVerify(b)}
                  className="rounded-lg bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950 disabled:opacity-40"
                >
                  {stepUpValid ? "Verify Bank Account" : "Step-Up Required"}
                </button>
              )}
            </div>
          ))}
        </div>
      )}
      {addressHolds.length > 0 && (
        <div className="space-y-1.5 pt-2">
          <p className="text-[11px] font-semibold uppercase tracking-wide text-amber-300">
            Active Mailing-Address / Check Payout Holds
          </p>
          <div className="divide-y divide-slate-800 rounded-lg border border-amber-500/30 bg-amber-950/20 text-xs">
            {addressHolds.map((p) => (
              <div key={p.id} className="flex flex-wrap items-center justify-between gap-2 px-4 py-2">
                <span className="font-medium text-white">
                  {p.profile_name} ({p.distribution_preference})
                </span>
                <span className="inline-flex items-center gap-1 text-[11px] text-amber-300">
                  <ShieldAlert className="h-3 w-3" /> {p.check_payout_hold_reason}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}
    </section>
  );
}
