import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  Briefcase,
  Building2,
  CheckCircle2,
  Download,
  Eye,
  FileSpreadsheet,
  FileText,
  KeyRound,
  Landmark,
  Mail,
  MessageSquare,
  Printer,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  UserCog,
  Users,
} from "lucide-react";
import { isWebAuthnSupported, registerPasskeyInBrowser } from "../lib/webauthn-browser";
import { InvestorDealRoomsPanel } from "./InvestorDealRoomsPanel";
import { PdfCanvasPreview } from "./PdfCanvasPreview";
import { SafeHtmlView } from "./SafeHtmlView";

type PortalSection =
  | "investments"
  | "deals"
  | "distributions"
  | "updates"
  | "tax"
  | "profile"
  | "account"
  | "contact";

const SECTION_PATHS: Record<PortalSection, string> = {
  investments: "/app/my-investments",
  deals: "/app/deals",
  distributions: "/app/distribution-history",
  updates: "/app/updates",
  tax: "/app/tax-center",
  profile: "/app/investment-profile",
  account: "/app/my-account",
  contact: "/app/contact-sponsor",
};

function initialSectionFromPath(): PortalSection {
  if (typeof window === "undefined") return "investments";
  const p = window.location.pathname;
  if (p.startsWith("/app/deals")) return "deals";
  if (p.startsWith("/app/distribution-history")) return "distributions";
  if (p.startsWith("/app/updates")) return "updates";
  if (p.startsWith("/app/tax-center")) return "tax";
  if (p.startsWith("/app/investment-profile")) return "profile";
  if (p.startsWith("/app/my-account")) return "account";
  if (p.startsWith("/app/contact-sponsor")) return "contact";
  return "investments";
}

interface InvestmentRow {
  id: string;
  offering_id: string;
  offering_name: string;
  profile_name: string;
  status: string;
  committed_cents: number;
  funded_cents: number;
  total_distributions_cents: number;
  total_roc_cents: number;
}

interface DistributionTx {
  id: string;
  offering_name: string;
  profile_name: string;
  tx_type: string;
  amount_cents: number;
  effective_date: string;
  reference: string | null;
  memo: string | null;
}

interface PortalUpdate {
  id: string;
  title: string;
  offering_name: string | null;
  body_html: string;
  published_at: string | null;
  attachments: Array<{
    id: string;
    title: string;
    filename: string;
    content_type: string;
    plaintext_size_bytes: number;
  }>;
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
  address_line1?: string | null;
  city?: string | null;
  state?: string | null;
  postal_code?: string | null;
  distribution_preference?: string;
  access_level: string;
  bankAccount?: {
    id: string;
    bankName: string;
    accountHolderName: string;
    accountType: string;
    routingLast4: string;
    accountLast4: string;
    verifiedAt: string | null;
    coolingOffUntil: string;
    payoutEligible: boolean;
    payoutHoldReason: string | null;
  } | null;
}

interface ProfileShareRow {
  id: string;
  shared_with_email: string;
  shared_with_name: string;
  permission: string;
  created_at: string;
}

interface PasskeyRow {
  id: string;
  nickname: string;
  algorithm: number;
  lastUsedAt: string | null;
  createdAt: string;
}

interface SessionRow {
  id: string;
  userAgent: string | null;
  lastSeenAt: string;
  createdAt: string;
  isCurrent: boolean;
}

interface FmvLetterData {
  generatedAt: string;
  asOfDate: string;
  firmName: string;
  canonicalDomain: string | null;
  profile: {
    id: string;
    profileName: string;
    legalName: string;
    entityType: string;
    maskedTaxId: string | null;
  };
  positions: Array<{
    holdingId: string;
    offeringName: string;
    committedCents: number | null;
    fundedCents: number;
    estimatedFmvCents: number;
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
  const [section, setSection] = useState<PortalSection>(initialSectionFromPath);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Portfolio & Distributions
  const [investments, setInvestments] = useState<InvestmentRow[]>([]);
  const [invSummary, setInvSummary] = useState({
    activeHoldingCount: 0,
    totalCommittedCents: 0,
    totalFundedCents: 0,
    totalDistributionsCents: 0,
  });
  const [transactions, setTransactions] = useState<DistributionTx[]>([]);
  const [distYear, setDistYear] = useState("");

  // Updates, Docs & Tax Center
  const [updates, setUpdates] = useState<PortalUpdate[]>([]);
  const [documents, setDocuments] = useState<PortalDoc[]>([]);
  const [taxDocs, setTaxDocs] = useState<PortalTaxDoc[]>([]);
  const [expectations, setExpectations] = useState<
    Array<{
      offering_id: string;
      offering_name: string;
      tax_year: number;
      expected_delivery_date: string | null;
      status: string;
    }>
  >([]);
  const [taxRequests, setTaxRequests] = useState<
    Array<{ id: string; profile_name: string; tax_year: number; document_type: string; status: string }>
  >([]);
  const [stepUpValid, setStepUpValid] = useState(false);
  const [allowedStepUpMethods, setAllowedStepUpMethods] = useState<string[]>([]);
  const [previewDoc, setPreviewDoc] = useState<{ id: string; title: string } | null>(null);
  const [fmvLetter, setFmvLetter] = useState<FmvLetterData | null>(null);
  const [fmvProfileId, setFmvProfileId] = useState("");
  const [fmvAsOfDate, setFmvAsOfDate] = useState(`${new Date().getUTCFullYear() - 1}-12-31`);

  // Tax Request form
  const [reqProfileId, setReqProfileId] = useState("");
  const [reqTaxYear, setReqTaxYear] = useState(new Date().getUTCFullYear() - 1);
  const [reqDocType, setReqDocType] = useState<"tax_k1" | "tax_other" | "fmv_letter">("tax_k1");
  const [reqNotes, setReqNotes] = useState("");

  // Profiles, Bank Accounts & Self-Service Sharing
  const [profiles, setProfiles] = useState<PortalProfile[]>([]);
  const [selectedProfileId, setSelectedProfileId] = useState("");
  const [profileShares, setProfileShares] = useState<ProfileShareRow[]>([]);
  const [bankForm, setBankForm] = useState({
    bankName: "",
    accountHolderName: "",
    accountType: "checking" as "checking" | "savings",
    routingNumber: "",
    accountNumber: "",
  });
  const [shareEmail, setShareEmail] = useState("");
  const [sharePerm, setSharePerm] = useState<"viewer" | "co_signer" | "cpa_tax_only">("cpa_tax_only");

  // My Account: Passkeys, Active Sessions, Dual-Confirmed Email Change
  const [passkeys, setPasskeys] = useState<PasskeyRow[]>([]);
  const [passkeysEnabled, setPasskeysEnabled] = useState(false);
  const [passkeyNickname, setPasskeyNickname] = useState("My Passkey");
  const [sessions, setSessions] = useState<SessionRow[]>([]);
  const [newEmailInput, setNewEmailInput] = useState("");

  // Contact Sponsor
  const [contactSubject, setContactSubject] = useState("");
  const [contactMessage, setContactMessage] = useState("");

  function navigateSection(next: PortalSection) {
    setSection(next);
    setError(null);
    setNotice(null);
    if (typeof window !== "undefined") {
      window.history.replaceState(null, "", SECTION_PATHS[next]);
    }
  }

  const loadAll = useCallback(async () => {
    try {
      const distQuery = distYear ? `?year=${encodeURIComponent(distYear)}` : "";
      const [invRes, distRes, uRes, dRes, tRes, pRes, pkRes, sRes] = await Promise.all([
        fetch("/api/portal/investments"),
        fetch(`/api/portal/distributions${distQuery}`),
        fetch("/api/portal/updates"),
        fetch("/api/portal/documents"),
        fetch("/api/portal/tax-documents"),
        fetch("/api/portal/profiles"),
        fetch("/api/auth/passkeys"),
        fetch("/api/auth/sessions"),
      ]);

      if (invRes.ok) {
        const d = (await invRes.json()) as {
          summary: typeof invSummary;
          investments: InvestmentRow[];
        };
        setInvSummary(d.summary);
        setInvestments(d.investments);
      }
      if (distRes.ok) {
        setTransactions(((await distRes.json()) as { transactions: DistributionTx[] }).transactions);
      }
      if (uRes.ok) setUpdates(((await uRes.json()) as { updates: PortalUpdate[] }).updates);
      if (dRes.ok) setDocuments(((await dRes.json()) as { documents: PortalDoc[] }).documents);
      if (tRes.ok) {
        const td = (await tRes.json()) as {
          stepUpValid: boolean;
          allowedStepUpMethods: string[];
          documents: PortalTaxDoc[];
          expectations: typeof expectations;
          requests: typeof taxRequests;
        };
        setStepUpValid(td.stepUpValid);
        setAllowedStepUpMethods(td.allowedStepUpMethods);
        setTaxDocs(td.documents);
        setExpectations(td.expectations);
        setTaxRequests(td.requests);
      }
      if (pRes.ok) {
        const pd = (await pRes.json()) as { profiles: PortalProfile[] };
        setProfiles(pd.profiles);
        if (pd.profiles[0]) {
          const firstId = pd.profiles[0].id;
          setSelectedProfileId((prev) => prev || firstId);
          setReqProfileId((prev) => prev || firstId);
          setFmvProfileId((prev) => prev || firstId);
        }
      }
      if (pkRes.ok) {
        const pkd = (await pkRes.json()) as { passkeysEnabled: boolean; passkeys: PasskeyRow[] };
        setPasskeysEnabled(pkd.passkeysEnabled);
        setPasskeys(pkd.passkeys);
      }
      if (sRes.ok) {
        setSessions(((await sRes.json()) as { sessions: SessionRow[] }).sessions);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load investor portal");
    }
  }, [distYear]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const loadShares = useCallback(async (profileId: string) => {
    if (!profileId) return;
    const res = await fetch(`/api/portal/profiles/${encodeURIComponent(profileId)}/shares`);
    if (res.ok) {
      setProfileShares(((await res.json()) as { shares: ProfileShareRow[] }).shares);
    } else {
      setProfileShares([]);
    }
  }, []);

  useEffect(() => {
    const prof = profiles.find((p) => p.id === selectedProfileId);
    if (prof && prof.access_level === "owner") {
      void loadShares(prof.id);
    } else {
      setProfileShares([]);
    }
  }, [selectedProfileId, profiles, loadShares]);

  async function handleSaveBankAccount(e: FormEvent) {
    e.preventDefault();
    if (!selectedProfileId) return;
    setError(null);
    setNotice(null);
    try {
      const res = await fetch("/api/bank-accounts", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ profileId: selectedProfileId, ...bankForm }),
      });
      const data = (await res.json().catch(() => ({}))) as { error?: string; coolingOffUntil?: string };
      if (!res.ok) throw new Error(data.error ?? "Failed to save bank account (step-up required)");
      setBankForm({
        bankName: "",
        accountHolderName: "",
        accountType: "checking",
        routingNumber: "",
        accountNumber: "",
      });
      setNotice(
        `Bank account saved & encrypted. Security alerts sent. Payouts held until sponsor verification and cooling-off (${data.coolingOffUntil?.slice(0, 16) ?? "72h"}).`
      );
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save bank account");
    }
  }

  async function handleGrantShare(e: FormEvent) {
    e.preventDefault();
    if (!selectedProfileId) return;
    setError(null);
    setNotice(null);
    try {
      const res = await fetch(`/api/portal/profiles/${encodeURIComponent(selectedProfileId)}/shares`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ sharedWithEmail: shareEmail, permission: sharePerm }),
      });
      const data = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) throw new Error(data.error ?? "Failed to share profile");
      setShareEmail("");
      setNotice("Profile access shared.");
      await loadShares(selectedProfileId);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to share profile");
    }
  }

  async function handleRevokeShare(shareId: string) {
    if (!selectedProfileId) return;
    setError(null);
    const res = await fetch(
      `/api/portal/profiles/${encodeURIComponent(selectedProfileId)}/shares/${encodeURIComponent(shareId)}`,
      { method: "DELETE" }
    );
    if (res.ok) {
      setNotice("Profile share revoked.");
      await loadShares(selectedProfileId);
    }
  }

  async function handleRegisterPasskey(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      await registerPasskeyInBrowser(passkeyNickname || "My Passkey");
      setNotice("Passkey registered! It is now enabled for passwordless sign-in and strong step-up.");
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Passkey registration failed");
    }
  }

  async function handleDeletePasskey(id: string) {
    setError(null);
    const res = await fetch(`/api/auth/passkeys/${encodeURIComponent(id)}`, { method: "DELETE" });
    if (res.ok) {
      setNotice("Passkey removed.");
      await loadAll();
    } else {
      const d = (await res.json().catch(() => ({}))) as { error?: string };
      setError(d.error ?? "Failed to remove passkey (step-up required)");
    }
  }

  async function handleRevokeSession(id: string) {
    setError(null);
    const res = await fetch(`/api/auth/sessions/${encodeURIComponent(id)}`, { method: "DELETE" });
    if (res.ok) {
      setNotice("Session revoked.");
      await loadAll();
    }
  }

  async function handleRevokeOtherSessions() {
    setError(null);
    const res = await fetch("/api/auth/sessions/revoke-others", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    });
    if (res.ok) {
      const d = (await res.json()) as { revokedCount: number };
      setNotice(`Signed out ${d.revokedCount} other session(s).`);
      await loadAll();
    }
  }

  async function handleRequestEmailChange(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      const res = await fetch("/api/auth/email-change/request", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ newEmail: newEmailInput }),
      });
      const d = (await res.json().catch(() => ({}))) as { error?: string; message?: string };
      if (!res.ok) throw new Error(d.error ?? "Email change request failed (step-up required)");
      setNewEmailInput("");
      setNotice(d.message ?? "Confirmation links sent to both current and new emails.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Email change request failed");
    }
  }

  async function handleContactSponsor(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      const res = await fetch("/api/portal/contact-sponsor", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ subject: contactSubject, message: contactMessage }),
      });
      const d = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) throw new Error(d.error ?? "Failed to send message");
      setContactSubject("");
      setContactMessage("");
      setNotice("Message sent to your sponsor team and logged in your account history.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to send message");
    }
  }

  async function handleSubmitTaxRequest(e: FormEvent) {
    e.preventDefault();
    if (!reqProfileId) return;
    setError(null);
    setNotice(null);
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
    if (res.ok) {
      setReqNotes("");
      setNotice("Submitted tax document request.");
      await loadAll();
    } else {
      const d = (await res.json().catch(() => ({}))) as { error?: string };
      setError(d.error ?? "Failed to submit request");
    }
  }

  async function handleLoadFmvLetter(e: FormEvent) {
    e.preventDefault();
    if (!fmvProfileId) return;
    setError(null);
    const res = await fetch(
      `/api/portal/fmv-letter?profileId=${encodeURIComponent(fmvProfileId)}&asOfDate=${encodeURIComponent(fmvAsOfDate)}`
    );
    const data = (await res.json().catch(() => ({}))) as { error?: string; letter?: FmvLetterData };
    if (res.ok && data.letter) setFmvLetter(data.letter);
    else setError(data.error ?? "Unable to generate FMV letter");
  }

  const selectedProfile = profiles.find((p) => p.id === selectedProfileId) ?? null;

  return (
    <div className="space-y-6">
      <nav className="flex flex-wrap gap-2 border-b border-slate-800 pb-3 print:hidden">
        {(
          [
            ["investments", "My Investments", Briefcase],
            ["deals", "Deal Rooms", Building2],
            ["distributions", "Distribution History", Landmark],
            ["updates", "Updates & Docs", Mail],
            ["tax", "Tax Center & K-1s", FileSpreadsheet],
            ["profile", "Investment Profile & Bank", Users],
            ["account", "My Account & Passkeys", UserCog],
            ["contact", "Contact Sponsor", MessageSquare],
          ] as const
        ).map(([key, label, Icon]) => (
          <button
            key={key}
            type="button"
            onClick={() => navigateSection(key)}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-2 text-xs font-semibold ${
              section === key
                ? "bg-emerald-500 text-slate-950"
                : "border border-slate-800 bg-slate-900/70 text-slate-300 hover:bg-slate-800"
            }`}
          >
            <Icon className="h-3.5 w-3.5" />
            {label}
          </button>
        ))}
      </nav>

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

      {/* 1. MY INVESTMENTS */}
      {section === "investments" && (
        <section className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-4">
            {[
              ["Active Positions", String(invSummary.activeHoldingCount)],
              ["Total Committed", formatUsd(invSummary.totalCommittedCents)],
              ["Total Funded", formatUsd(invSummary.totalFundedCents)],
              ["Total Distributions", formatUsd(invSummary.totalDistributionsCents)],
            ].map(([label, val]) => (
              <div key={label} className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
                <p className="text-[11px] uppercase tracking-wide text-slate-400">{label}</p>
                <p className="mt-1 text-lg font-bold text-white">{val}</p>
              </div>
            ))}
          </div>
          <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/60">
            <table className="w-full text-left text-xs text-slate-200">
              <thead className="bg-slate-950/80 text-[11px] uppercase text-slate-400">
                <tr>
                  <th className="px-4 py-2.5">Offering</th>
                  <th className="px-4 py-2.5">Entity / Profile</th>
                  <th className="px-4 py-2.5">Status</th>
                  <th className="px-4 py-2.5 text-right">Committed</th>
                  <th className="px-4 py-2.5 text-right">Funded</th>
                  <th className="px-4 py-2.5 text-right">Distributions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {investments.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-6 text-center text-slate-400">
                      No investment holdings recorded yet.
                    </td>
                  </tr>
                ) : (
                  investments.map((inv) => (
                    <tr key={inv.id}>
                      <td className="px-4 py-2.5 font-medium text-white">{inv.offering_name}</td>
                      <td className="px-4 py-2.5 text-slate-300">{inv.profile_name}</td>
                      <td className="px-4 py-2.5 text-slate-400">{inv.status}</td>
                      <td className="px-4 py-2.5 text-right font-mono">{formatUsd(inv.committed_cents)}</td>
                      <td className="px-4 py-2.5 text-right font-mono">{formatUsd(inv.funded_cents)}</td>
                      <td className="px-4 py-2.5 text-right font-mono text-emerald-300">
                        {formatUsd(inv.total_distributions_cents)}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* 1b. LP DEAL ROOMS (506(b) Gated & 506(c) Open) */}
      {section === "deals" && (
        <InvestorDealRoomsPanel
          profiles={profiles.map((p) => ({
            id: p.id,
            profile_name: p.profile_name,
            access_level: p.access_level,
          }))}
          onPreviewPdf={(doc) => setPreviewDoc(doc)}
        />
      )}

      {/* 2. DISTRIBUTION HISTORY (CSV + Printable PDF) */}
      {section === "distributions" && (
        <section className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3 print:hidden">
            <div className="flex items-center gap-2 text-xs">
              <label className="text-slate-400">Filter Year:</label>
              <input
                type="text"
                placeholder="e.g. 2025"
                value={distYear}
                onChange={(e) => setDistYear(e.target.value)}
                className="w-24 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1 text-white"
              />
            </div>
            <div className="flex items-center gap-2">
              <a
                href={`/api/portal/distributions/export.csv${distYear ? `?year=${encodeURIComponent(distYear)}` : ""}`}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
              >
                <Download className="h-3.5 w-3.5" /> Export CSV
              </a>
              <button
                type="button"
                onClick={() => window.print()}
                className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
              >
                <Printer className="h-3.5 w-3.5" /> Print / Save PDF
              </button>
            </div>
          </div>

          <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/60 print:border-slate-300 print:bg-white print:text-slate-900">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-950/80 text-[11px] uppercase text-slate-400 print:bg-slate-100 print:text-slate-700">
                <tr>
                  <th className="px-4 py-2.5">Date</th>
                  <th className="px-4 py-2.5">Offering</th>
                  <th className="px-4 py-2.5">Profile</th>
                  <th className="px-4 py-2.5">Type</th>
                  <th className="px-4 py-2.5 text-right">Amount</th>
                  <th className="px-4 py-2.5">Reference</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800 print:divide-slate-200">
                {transactions.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-6 text-center text-slate-400">
                      No posted transactions found.
                    </td>
                  </tr>
                ) : (
                  transactions.map((tx) => (
                    <tr key={tx.id}>
                      <td className="px-4 py-2.5 font-mono">{tx.effective_date}</td>
                      <td className="px-4 py-2.5 font-medium">{tx.offering_name}</td>
                      <td className="px-4 py-2.5">{tx.profile_name}</td>
                      <td className="px-4 py-2.5">{tx.tx_type}</td>
                      <td className="px-4 py-2.5 text-right font-mono">{formatUsd(tx.amount_cents)}</td>
                      <td className="px-4 py-2.5 text-slate-400">{tx.reference ?? "—"}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* 3. UPDATES & GENERAL DOCS */}
      {section === "updates" && (
        <div className="space-y-6">
          <section className="space-y-3">
            <h2 className="text-base font-semibold text-white">Investor Updates</h2>
            {updates.length === 0 ? (
              <p className="rounded-xl border border-slate-800 bg-slate-900/50 p-5 text-xs text-slate-400">
                No published investor updates yet.
              </p>
            ) : (
              updates.map((u) => (
                <article
                  key={u.id}
                  className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-3"
                >
                  <div className="border-b border-slate-800 pb-2">
                    <h3 className="text-sm font-semibold text-white">{u.title}</h3>
                    <p className="text-xs text-slate-400">
                      {u.offering_name ? `${u.offering_name} · ` : ""}
                      {u.published_at ? u.published_at.slice(0, 10) : ""}
                    </p>
                  </div>
                  {u.performanceSummary && (
                    <div className="rounded-lg border border-emerald-500/20 bg-emerald-500/5 px-3 py-2 text-xs text-emerald-200">
                      Your Position Summary: Committed {formatUsd(u.performanceSummary.committedCents)} · Funded{" "}
                      {formatUsd(u.performanceSummary.fundedCents)}
                    </div>
                  )}
                  <SafeHtmlView html={u.body_html} />
                  {u.attachments.length > 0 && (
                    <div className="flex flex-wrap gap-2 border-t border-slate-800 pt-2">
                      {u.attachments.map((att) => (
                        <div
                          key={att.id}
                          className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1 text-xs"
                        >
                          <span>{att.title}</span>
                          {att.content_type === "application/pdf" && (
                            <button
                              type="button"
                              onClick={() => setPreviewDoc({ id: att.id, title: att.title })}
                              className="text-emerald-400 hover:underline"
                            >
                              Preview
                            </button>
                          )}
                          <a href={`/api/documents/${encodeURIComponent(att.id)}/download`}>
                            <Download className="h-3.5 w-3.5" />
                          </a>
                        </div>
                      ))}
                    </div>
                  )}
                </article>
              ))
            )}
          </section>

          <section className="space-y-3">
            <h2 className="flex items-center gap-2 text-base font-semibold text-white">
              <FileText className="h-4 w-4 text-emerald-400" /> General Documents
            </h2>
            {documents.length === 0 ? (
              <p className="rounded-xl border border-slate-800 bg-slate-900/50 p-5 text-xs text-slate-400">
                No documents available yet.
              </p>
            ) : (
              <div className="divide-y divide-slate-800 rounded-xl border border-slate-800 bg-slate-900/60">
                {documents.map((doc) => (
                  <div
                    key={doc.id}
                    className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 text-xs"
                  >
                    <div>
                      <p className="font-medium text-white">{doc.title}</p>
                      <p className="text-slate-400">{doc.category} · {doc.created_at.slice(0, 10)}</p>
                    </div>
                    <div className="flex items-center gap-2">
                      {doc.content_type === "application/pdf" && (
                        <button
                          type="button"
                          onClick={() => setPreviewDoc({ id: doc.id, title: doc.title })}
                          className="inline-flex items-center gap-1 rounded border border-slate-700 px-2 py-1 text-emerald-300"
                        >
                          <Eye className="h-3.5 w-3.5" /> Preview
                        </button>
                      )}
                      <a
                        href={`/api/documents/${encodeURIComponent(doc.id)}/download`}
                        className="inline-flex items-center gap-1 rounded bg-emerald-500 px-2.5 py-1 font-medium text-slate-950"
                      >
                        <Download className="h-3.5 w-3.5" /> Download
                      </a>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>
        </div>
      )}

      {/* 4. TAX CENTER & PRINTABLE FMV LETTER */}
      {section === "tax" && (
        <div className="space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-2 print:hidden">
            <h2 className="text-base font-semibold text-white">Tax Center &amp; Schedule K-1s</h2>
            {!stepUpValid && (
              <span className="inline-flex items-center gap-1.5 rounded-full border border-amber-500/40 bg-amber-950/40 px-3 py-1 text-[11px] text-amber-200">
                <ShieldAlert className="h-3.5 w-3.5" />
                Step-up ({allowedStepUpMethods.join(" / ")}) required in top bar to download K-1s
              </span>
            )}
          </div>

          <div className="divide-y divide-slate-800 rounded-xl border border-slate-800 bg-slate-900/60 print:hidden">
            {taxDocs.length === 0 ? (
              <p className="p-5 text-xs text-slate-400">No tax documents uploaded yet.</p>
            ) : (
              taxDocs.map((doc) => (
                <div
                  key={doc.id}
                  className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 text-xs"
                >
                  <div>
                    <p className="font-medium text-white">
                      {doc.tax_year ? `${doc.tax_year} · ` : ""}
                      {doc.title}
                    </p>
                    <p className="text-slate-400">
                      {doc.legal_name ?? doc.profile_name}
                      {doc.offering_name ? ` · ${doc.offering_name}` : ""}
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    {doc.content_type === "application/pdf" && (
                      <button
                        type="button"
                        disabled={!stepUpValid}
                        onClick={() => setPreviewDoc({ id: doc.id, title: doc.title })}
                        className="rounded border border-slate-700 px-2.5 py-1 text-emerald-300 disabled:opacity-40"
                      >
                        Preview
                      </button>
                    )}
                    <a
                      href={`/api/documents/${encodeURIComponent(doc.id)}/download`}
                      className={`rounded bg-emerald-500 px-2.5 py-1 font-medium text-slate-950 ${
                        stepUpValid ? "" : "pointer-events-none opacity-40"
                      }`}
                    >
                      Download
                    </a>
                  </div>
                </div>
              ))
            )}
          </div>

          {expectations.length > 0 && (
            <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 text-xs print:hidden">
              <p className="mb-2 font-semibold text-white">Expected K-1 Delivery Dates</p>
              <div className="grid gap-2 sm:grid-cols-2">
                {expectations.map((ex) => (
                  <div key={`${ex.offering_id}-${ex.tax_year}`} className="rounded border border-slate-800 p-2.5">
                    <p className="font-medium text-slate-200">{ex.tax_year} · {ex.offering_name}</p>
                    <p className="text-slate-400">Target: {ex.expected_delivery_date ?? "TBD"} ({ex.status})</p>
                  </div>
                ))}
              </div>
            </div>
          )}

          {profiles.length > 0 && (
            <div className="grid gap-4 lg:grid-cols-2 print:hidden">
              <form
                onSubmit={handleSubmitTaxRequest}
                className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-2.5 text-xs"
              >
                <p className="font-semibold text-white">Request Tax Documents</p>
                <div className="grid gap-2 sm:grid-cols-2">
                  <select
                    value={reqProfileId}
                    onChange={(e) => setReqProfileId(e.target.value)}
                    className="rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-white"
                  >
                    {profiles.map((p) => (
                      <option key={p.id} value={p.id}>{p.legal_name}</option>
                    ))}
                  </select>
                  <input
                    type="number"
                    min={2000}
                    max={2100}
                    value={reqTaxYear}
                    onChange={(e) => setReqTaxYear(Number(e.target.value))}
                    className="rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-white"
                  />
                </div>
                <select
                  value={reqDocType}
                  onChange={(e) => setReqDocType(e.target.value as "tax_k1" | "tax_other" | "fmv_letter")}
                  className="w-full rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-white"
                >
                  <option value="tax_k1">Schedule K-1</option>
                  <option value="tax_other">Other Tax Document</option>
                  <option value="fmv_letter">Fair Market Value Letter</option>
                </select>
                <input
                  type="text"
                  placeholder="Optional note"
                  value={reqNotes}
                  onChange={(e) => setReqNotes(e.target.value)}
                  className="w-full rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-white"
                />
                <button type="submit" className="rounded bg-emerald-500 px-3 py-1.5 font-semibold text-slate-950">
                  Submit Request
                </button>
                {taxRequests.slice(0, 3).map((r) => (
                  <p key={r.id} className="text-[11px] text-slate-400">
                    {r.tax_year} {r.document_type} ({r.profile_name}) — {r.status}
                  </p>
                ))}
              </form>

              <form
                onSubmit={handleLoadFmvLetter}
                className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-2.5 text-xs"
              >
                <p className="font-semibold text-white">Printable FMV Letter</p>
                <div className="grid gap-2 sm:grid-cols-2">
                  <select
                    value={fmvProfileId}
                    onChange={(e) => setFmvProfileId(e.target.value)}
                    className="rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-white"
                  >
                    {profiles.map((p) => (
                      <option key={p.id} value={p.id}>{p.legal_name}</option>
                    ))}
                  </select>
                  <input
                    type="date"
                    value={fmvAsOfDate}
                    onChange={(e) => setFmvAsOfDate(e.target.value)}
                    className="rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-white"
                  />
                </div>
                <button
                  type="submit"
                  className="inline-flex items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/10 px-3 py-1.5 font-semibold text-emerald-300"
                >
                  <Printer className="h-3.5 w-3.5" /> Generate FMV Letter
                </button>
              </form>
            </div>
          )}

          {fmvLetter && (
            <section className="rounded-xl border border-slate-700 bg-white p-6 text-slate-900 space-y-4 print:border-0 print:p-0">
              <div className="flex items-start justify-between border-b border-slate-300 pb-3">
                <div>
                  <h3 className="text-lg font-bold">{fmvLetter.firmName}</h3>
                  <p className="text-xs text-slate-600">FMV Valuation Statement · As of {fmvLetter.asOfDate}</p>
                </div>
                <div className="flex gap-2 print:hidden">
                  <button
                    type="button"
                    onClick={() => window.print()}
                    className="rounded bg-slate-900 px-3 py-1 text-xs font-semibold text-white"
                  >
                    Print / PDF
                  </button>
                  <button
                    type="button"
                    onClick={() => setFmvLetter(null)}
                    className="rounded border border-slate-300 px-2.5 py-1 text-xs"
                  >
                    Close
                  </button>
                </div>
              </div>
              <p className="text-xs">
                <strong>{fmvLetter.profile.legalName}</strong> ({fmvLetter.profile.entityType}
                {fmvLetter.profile.maskedTaxId ? ` · Tax ID ${fmvLetter.profile.maskedTaxId}` : ""})
              </p>
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-300">
                    <th className="py-1.5">Offering</th>
                    {fmvLetter.totalCommittedCents !== null && <th className="py-1.5 text-right">Committed</th>}
                    <th className="py-1.5 text-right">Funded Basis</th>
                    <th className="py-1.5 text-right">Estimated FMV</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200">
                  {fmvLetter.positions.map((pos) => (
                    <tr key={pos.holdingId}>
                      <td className="py-1.5">{pos.offeringName}</td>
                      {fmvLetter.totalCommittedCents !== null && (
                        <td className="py-1.5 text-right">
                          {pos.committedCents !== null ? formatUsd(pos.committedCents) : "—"}
                        </td>
                      )}
                      <td className="py-1.5 text-right">{formatUsd(pos.fundedCents)}</td>
                      <td className="py-1.5 text-right font-semibold">{formatUsd(pos.estimatedFmvCents)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <p className="text-[11px] text-slate-600">{fmvLetter.disclaimer}</p>
            </section>
          )}
        </div>
      )}

      {/* 5. INVESTMENT PROFILE, BANK CONTROLS & PROFILE SHARING */}
      {section === "profile" && (
        <div className="space-y-5">
          {profiles.length === 0 ? (
            <p className="rounded-xl border border-slate-800 bg-slate-900/50 p-5 text-xs text-slate-400">
              No investor profiles associated with your account.
            </p>
          ) : (
            <>
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <label className="text-slate-400">Active Profile:</label>
                <select
                  value={selectedProfileId}
                  onChange={(e) => setSelectedProfileId(e.target.value)}
                  className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-white"
                >
                  {profiles.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.legal_name} ({p.entity_type} · {p.access_level})
                    </option>
                  ))}
                </select>
              </div>

              {selectedProfile && selectedProfile.access_level !== "cpa_tax_only" && (
                <div className="grid gap-5 lg:grid-cols-2">
                  {/* Bank Account & Payout Fraud Controls */}
                  <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-4 text-xs">
                    <h3 className="flex items-center gap-2 text-sm font-semibold text-white">
                      <Landmark className="h-4 w-4 text-emerald-400" />
                      Distribution Bank Account (Encrypted)
                    </h3>
                    {selectedProfile.bankAccount ? (
                      <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 space-y-1">
                        <p className="font-medium text-white">
                          {selectedProfile.bankAccount.bankName} ({selectedProfile.bankAccount.accountType})
                        </p>
                        <p className="text-slate-400">
                          Routing ••{selectedProfile.bankAccount.routingLast4} · Account ••
                          {selectedProfile.bankAccount.accountLast4}
                        </p>
                        {selectedProfile.bankAccount.payoutEligible ? (
                          <p className="inline-flex items-center gap-1 text-emerald-400">
                            <CheckCircle2 className="h-3.5 w-3.5" /> Verified &amp; payout eligible
                          </p>
                        ) : (
                          <p className="inline-flex items-center gap-1 text-amber-300">
                            <ShieldAlert className="h-3.5 w-3.5" /> Payout Hold:{" "}
                            {selectedProfile.bankAccount.payoutHoldReason}
                          </p>
                        )}
                      </div>
                    ) : (
                      <p className="text-slate-400">No distribution bank account saved yet.</p>
                    )}

                    {(selectedProfile.access_level === "owner" ||
                      selectedProfile.access_level === "co_signer" ||
                      selectedProfile.access_level === "sponsor") && (
                      <form onSubmit={handleSaveBankAccount} className="space-y-2.5 border-t border-slate-800 pt-3">
                        <p className="font-medium text-slate-200">
                          Add / Replace Bank Account (Requires Step-Up · Triggers Cooling-Off &amp; Alerts)
                        </p>
                        <input
                          type="text"
                          required
                          placeholder="Bank Name"
                          value={bankForm.bankName}
                          onChange={(e) => setBankForm((b) => ({ ...b, bankName: e.target.value }))}
                          className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
                        />
                        <input
                          type="text"
                          required
                          placeholder="Account Holder Legal Name"
                          value={bankForm.accountHolderName}
                          onChange={(e) => setBankForm((b) => ({ ...b, accountHolderName: e.target.value }))}
                          className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
                        />
                        <div className="grid gap-2 sm:grid-cols-3">
                          <select
                            value={bankForm.accountType}
                            onChange={(e) =>
                              setBankForm((b) => ({
                                ...b,
                                accountType: e.target.value as "checking" | "savings",
                              }))
                            }
                            className="rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-white"
                          >
                            <option value="checking">Checking</option>
                            <option value="savings">Savings</option>
                          </select>
                          <input
                            type="text"
                            required
                            placeholder="9-digit ABA Routing"
                            value={bankForm.routingNumber}
                            onChange={(e) => setBankForm((b) => ({ ...b, routingNumber: e.target.value }))}
                            className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
                          />
                          <input
                            type="password"
                            required
                            placeholder="Account Number"
                            value={bankForm.accountNumber}
                            onChange={(e) => setBankForm((b) => ({ ...b, accountNumber: e.target.value }))}
                            className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
                          />
                        </div>
                        <button
                          type="submit"
                          disabled={!stepUpValid}
                          className="rounded-lg bg-emerald-500 px-3 py-1.5 font-semibold text-slate-950 disabled:opacity-40"
                        >
                          {stepUpValid ? "Encrypt & Save Bank Details" : "Complete Step-Up to Edit Bank"}
                        </button>
                      </form>
                    )}
                  </div>

                  {/* Owner-Only Profile Sharing */}
                  {selectedProfile.access_level === "owner" && (
                    <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-4 text-xs">
                      <h3 className="flex items-center gap-2 text-sm font-semibold text-white">
                        <Users className="h-4 w-4 text-emerald-400" />
                        Profile Sharing (CPA / Co-Signer / Viewer)
                      </h3>
                      <form onSubmit={handleGrantShare} className="space-y-2.5">
                        <input
                          type="email"
                          required
                          placeholder="Registered user email (e.g. cpa@firm.com)"
                          value={shareEmail}
                          onChange={(e) => setShareEmail(e.target.value)}
                          className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
                        />
                        <div className="flex gap-2">
                          <select
                            value={sharePerm}
                            onChange={(e) =>
                              setSharePerm(e.target.value as "viewer" | "co_signer" | "cpa_tax_only")
                            }
                            className="flex-1 rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-white"
                          >
                            <option value="cpa_tax_only">CPA — Tax Docs &amp; FMV Only</option>
                            <option value="viewer">Viewer — Read-Only Portfolio</option>
                            <option value="co_signer">Co-Signer — Full Profile Access</option>
                          </select>
                          <button
                            type="submit"
                            disabled={!stepUpValid}
                            className="rounded-lg bg-emerald-500 px-3 py-1.5 font-semibold text-slate-950 disabled:opacity-40"
                          >
                            Share
                          </button>
                        </div>
                      </form>
                      <div className="divide-y divide-slate-800 rounded border border-slate-800">
                        {profileShares.length === 0 ? (
                          <p className="p-3 text-slate-400">No active shares on this profile.</p>
                        ) : (
                          profileShares.map((s) => (
                            <div key={s.id} className="flex items-center justify-between px-3 py-2">
                              <div>
                                <p className="font-medium text-white">{s.shared_with_name}</p>
                                <p className="text-[11px] text-slate-400">
                                  {s.shared_with_email} · {s.permission}
                                </p>
                              </div>
                              <button
                                type="button"
                                onClick={() => void handleRevokeShare(s.id)}
                                className="text-rose-400 hover:underline"
                              >
                                Revoke
                              </button>
                            </div>
                          ))
                        )}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </>
          )}
        </div>
      )}

      {/* 6. MY ACCOUNT: PASSKEYS, ACTIVE SESSIONS & DUAL-CONFIRMED EMAIL CHANGE */}
      {section === "account" && (
        <div className="grid gap-5 lg:grid-cols-2 text-xs">
          {/* Passkeys */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-4">
            <h3 className="flex items-center gap-2 text-sm font-semibold text-white">
              <KeyRound className="h-4 w-4 text-emerald-400" />
              WebAuthn Passkeys
            </h3>
            <p className="text-slate-400">
              Passkeys bind strictly to your firm&apos;s canonical custom domain (blocked on *.workers.dev) and satisfy strong MFA &amp; step-up.
            </p>
            {passkeysEnabled && isWebAuthnSupported() ? (
              <form onSubmit={handleRegisterPasskey} className="flex gap-2">
                <input
                  type="text"
                  required
                  value={passkeyNickname}
                  onChange={(e) => setPasskeyNickname(e.target.value)}
                  placeholder="Device nickname (e.g. MacBook Touch ID)"
                  className="flex-1 rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
                />
                <button
                  type="submit"
                  disabled={!stepUpValid}
                  className="rounded-lg bg-emerald-500 px-3 py-1.5 font-semibold text-slate-950 disabled:opacity-40"
                >
                  Register Passkey
                </button>
              </form>
            ) : (
              <p className="text-amber-300">
                Passkeys require a custom canonical domain and WebAuthn-capable browser.
              </p>
            )}
            <div className="divide-y divide-slate-800 rounded border border-slate-800">
              {passkeys.length === 0 ? (
                <p className="p-3 text-slate-400">No passkeys registered yet.</p>
              ) : (
                passkeys.map((pk) => (
                  <div key={pk.id} className="flex items-center justify-between px-3 py-2">
                    <div>
                      <p className="font-medium text-white">{pk.nickname}</p>
                      <p className="text-[11px] text-slate-400">
                        Added {pk.createdAt.slice(0, 10)}
                        {pk.lastUsedAt ? ` · Last used ${pk.lastUsedAt.slice(0, 10)}` : ""}
                      </p>
                    </div>
                    <button
                      type="button"
                      disabled={!stepUpValid}
                      onClick={() => void handleDeletePasskey(pk.id)}
                      className="inline-flex items-center gap-1 text-rose-400 hover:underline disabled:opacity-40"
                    >
                      <Trash2 className="h-3.5 w-3.5" /> Remove
                    </button>
                  </div>
                ))
              )}
            </div>
          </div>

          {/* Active Sessions & Dual-Confirmed Email Change */}
          <div className="space-y-5">
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="flex items-center gap-2 text-sm font-semibold text-white">
                  <ShieldCheck className="h-4 w-4 text-emerald-400" />
                  Active Sessions
                </h3>
                <button
                  type="button"
                  onClick={() => void handleRevokeOtherSessions()}
                  className="text-[11px] text-amber-300 hover:underline"
                >
                  Sign Out Other Sessions
                </button>
              </div>
              <div className="divide-y divide-slate-800 rounded border border-slate-800">
                {sessions.map((s) => (
                  <div key={s.id} className="flex items-center justify-between px-3 py-2">
                    <div>
                      <p className="font-medium text-white">
                        {s.isCurrent ? "Current Session" : "Active Session"}
                      </p>
                      <p className="text-[11px] text-slate-400">
                        {(s.userAgent ?? "Browser").slice(0, 50)} · Last seen {s.lastSeenAt.slice(0, 16)}
                      </p>
                    </div>
                    {!s.isCurrent && (
                      <button
                        type="button"
                        onClick={() => void handleRevokeSession(s.id)}
                        className="text-rose-400 hover:underline"
                      >
                        Revoke
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </div>

            <form
              onSubmit={handleRequestEmailChange}
              className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-3"
            >
              <h3 className="text-sm font-semibold text-white">Change Email Address (Dual Confirmation)</h3>
              <p className="text-slate-400">
                Requires step-up verification plus confirmation from BOTH your current email and your new email address. If you lost access to your old email, contact your sponsor administrator for an audited email update.
              </p>
              <div className="flex gap-2">
                <input
                  type="email"
                  required
                  placeholder="new-email@example.com"
                  value={newEmailInput}
                  onChange={(e) => setNewEmailInput(e.target.value)}
                  className="flex-1 rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
                />
                <button
                  type="submit"
                  disabled={!stepUpValid}
                  className="rounded-lg bg-emerald-500 px-3 py-1.5 font-semibold text-slate-950 disabled:opacity-40"
                >
                  Request Change
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* 7. CONTACT SPONSOR */}
      {section === "contact" && (
        <form
          onSubmit={handleContactSponsor}
          className="max-w-xl rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-3 text-xs"
        >
          <h2 className="flex items-center gap-2 text-base font-semibold text-white">
            <MessageSquare className="h-4 w-4 text-emerald-400" />
            Contact Sponsor Team
          </h2>
          <p className="text-slate-400">
            Messages are securely delivered to your sponsor administrators and recorded in your investor relationship timeline.
          </p>
          <input
            type="text"
            required
            placeholder="Subject"
            value={contactSubject}
            onChange={(e) => setContactSubject(e.target.value)}
            className="w-full rounded border border-slate-700 bg-slate-950 px-3 py-2 text-white"
          />
          <textarea
            required
            rows={5}
            placeholder="How can our investor relations team help?"
            value={contactMessage}
            onChange={(e) => setContactMessage(e.target.value)}
            className="w-full rounded border border-slate-700 bg-slate-950 px-3 py-2 text-white"
          />
          <button
            type="submit"
            className="rounded-lg bg-emerald-500 px-4 py-2 font-semibold text-slate-950 hover:bg-emerald-400"
          >
            Send Message
          </button>
        </form>
      )}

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
