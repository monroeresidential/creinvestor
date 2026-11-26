import { useEffect, useState, type FormEvent } from "react";
import { Building2, KeyRound, ShieldAlert, ShieldCheck } from "lucide-react";
import { TurnstileWidget } from "./TurnstileWidget";
import { CrmWorkspace } from "./components/CrmWorkspace";
import { InvestorPortal } from "./components/InvestorPortal";
import { PublicDealRoomView } from "./components/PublicDealRoomView";
import { isWebAuthnSupported, runPasskeyAssertionInBrowser } from "./lib/webauthn-browser";

interface AppStatus {
  setupStep: number;
  setupCompleted: boolean;
  recoveryKitConfirmed: boolean;
  canonicalDomain: string | null;
  firmName: string;
  keyStatus: string;
  keyWarning: string | null;
  turnstileSiteKey: string | null;
}

interface MeResponse {
  user: {
    id: string;
    email: string;
    fullName: string;
    role: string;
    totpEnabled: boolean;
    totpLocked: boolean;
    passkeyCount?: number;
  };
  mfaVerified: boolean;
  stepUpValid: boolean;
  allowedStepUpMethods: Array<"totp" | "email_otp" | "passkey">;
}

function consumeFragmentToken(expectedPrefix: string): string | null {
  if (typeof window === "undefined") return null;
  if (!window.location.pathname.startsWith(expectedPrefix)) return null;
  const hash = window.location.hash.startsWith("#")
    ? window.location.hash.slice(1)
    : window.location.hash;
  const params = new URLSearchParams(hash);
  const token = params.get("token");
  if (token) {
    // Strip sensitive token from URL fragment immediately so it never stays in browser history.
    window.history.replaceState(null, "", expectedPrefix);
    return token;
  }
  return null;
}

export function App() {
  const [status, setStatus] = useState<AppStatus | null>(null);
  const [me, setMe] = useState<MeResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Route views for fragment-token flows (/reset-password, /invite, /preferences)
  const [isResetConfirmView, setIsResetConfirmView] = useState<boolean>(() =>
    typeof window !== "undefined" && window.location.pathname.startsWith("/reset-password")
  );
  const [resetToken, setResetToken] = useState<string>(
    () => consumeFragmentToken("/reset-password") ?? ""
  );
  const [isInviteView, setIsInviteView] = useState<boolean>(() =>
    typeof window !== "undefined" && window.location.pathname.startsWith("/invite")
  );
  const [inviteToken] = useState<string>(() => consumeFragmentToken("/invite") ?? "");
  const [invitePassword, setInvitePassword] = useState("");
  const [isPreferencesView, setIsPreferencesView] = useState<boolean>(() =>
    typeof window !== "undefined" && window.location.pathname.startsWith("/preferences")
  );
  const [prefToken] = useState<string>(() => consumeFragmentToken("/preferences") ?? "");
  const [prefState, setPrefState] = useState<{
    maskedEmail: string;
    investorUpdatesOptOut: boolean;
    marketingProspectsOptOut: boolean;
  } | null>(null);
  const [isEmailChangeView, setIsEmailChangeView] = useState<boolean>(() =>
    typeof window !== "undefined" && window.location.pathname.startsWith("/confirm-email-change")
  );
  const [emailChangeToken] = useState<string>(
    () => consumeFragmentToken("/confirm-email-change") ?? ""
  );
  const [emailChangeStatus, setEmailChangeStatus] = useState<string | null>(null);
  const [isPublicDealsView, setIsPublicDealsView] = useState<boolean>(() =>
    typeof window !== "undefined" && (window.location.pathname === "/deals" || window.location.pathname.startsWith("/deals/"))
  );
  const [publicDealSlug] = useState<string | null>(() => {
    if (typeof window === "undefined") return null;
    const m = /^\/deals\/([^/]+)$/.exec(window.location.pathname);
    return m?.[1] ? decodeURIComponent(m[1]) : null;
  });
  const [portalViewMode, setPortalViewMode] = useState<"sponsor" | "investor">("sponsor");
  const [resetNewPassword, setResetNewPassword] = useState("");
  const [showForgotPassword, setShowForgotPassword] = useState(false);
  const [forgotEmail, setForgotEmail] = useState("");

  // Turnstile token state
  const [turnstileToken, setTurnstileToken] = useState("");
  const [turnstileResetCounter, setTurnstileResetCounter] = useState(0);

  // Setup wizard form state
  const [setupToken, setSetupToken] = useState("");
  const [canonicalDomain, setCanonicalDomain] = useState("creinvestor.app");
  const [firmName, setFirmName] = useState("");
  const [senderEmail, setSenderEmail] = useState("");
  const [masterKeyConfirm, setMasterKeyConfirm] = useState("");
  const [adminEmail, setAdminEmail] = useState("");
  const [adminFullName, setAdminFullName] = useState("");
  const [adminPassword, setAdminPassword] = useState("");
  const [totpProvision, setTotpProvision] = useState<{
    secretBase32: string;
    otpauthUri: string;
  } | null>(null);
  const [totpCode, setTotpCode] = useState("");
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);

  // Login, MFA & Step-Up state
  const [loginEmail, setLoginEmail] = useState("");
  const [loginPassword, setLoginPassword] = useState("");
  const [mfaMethod, setMfaMethod] = useState<"totp" | "recovery_code">("totp");
  const [mfaCode, setMfaCode] = useState("");
  const [stepUpCode, setStepUpCode] = useState("");

  async function refreshState() {
    try {
      const statusRes = await fetch("/api/status");
      if (statusRes.ok) {
        const s = (await statusRes.json()) as AppStatus;
        setStatus(s);
        if (s.canonicalDomain) setCanonicalDomain(s.canonicalDomain);
      }
      const meRes = await fetch("/api/auth/me");
      if (meRes.ok) {
        const meData = (await meRes.json()) as MeResponse;
        setMe(meData);
        if (meData.user.totpLocked) {
          setMfaMethod("recovery_code");
        }
      } else {
        setMe(null);
      }
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Unable to load application status");
    }
  }

  useEffect(() => {
    void refreshState();
  }, []);

  useEffect(() => {
    if (!isEmailChangeView || !emailChangeToken) return;
    async function confirmEmailChange() {
      try {
        const res = await fetch("/api/auth/email-change/confirm", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ token: emailChangeToken }),
        });
        const data = (await res.json().catch(() => ({}))) as {
          error?: string;
          completed?: boolean;
          remainingSide?: string;
          message?: string;
        };
        if (!res.ok) {
          setEmailChangeStatus(data.error ?? "Email change confirmation failed.");
          return;
        }
        setEmailChangeStatus(
          data.completed
            ? data.message ?? "Email address updated. Please sign in with your new email."
            : `Confirmed! Please also click the confirmation link sent to your ${
                data.remainingSide === "new_email" ? "new" : "current"
              } email address.`
        );
      } catch {
        setEmailChangeStatus("Unable to confirm email change.");
      }
    }
    void confirmEmailChange();
  }, [isEmailChangeView, emailChangeToken]);

  async function handlePasskeyLogin() {
    setError(null);
    setNotice(null);
    try {
      await runPasskeyAssertionInBrowser("login", loginEmail || undefined);
      setNotice("Signed in with Passkey.");
      await refreshState();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Passkey sign-in failed");
    }
  }

  async function handlePasskeyStepUp() {
    setError(null);
    setNotice(null);
    try {
      await runPasskeyAssertionInBrowser("step_up");
      setNotice("Passkey verification complete.");
      await refreshState();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Passkey verification failed");
    }
  }

  useEffect(() => {
    if (!isPreferencesView || !prefToken) return;
    async function loadPrefs() {
      try {
        const res = await fetch("/api/email/preferences/lookup", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ token: prefToken }),
        });
        if (res.ok) {
          const data = (await res.json()) as {
            maskedEmail: string;
            preferences: { investorUpdatesOptOut: boolean; marketingProspectsOptOut: boolean };
          };
          setPrefState({
            maskedEmail: data.maskedEmail,
            investorUpdatesOptOut: data.preferences.investorUpdatesOptOut,
            marketingProspectsOptOut: data.preferences.marketingProspectsOptOut,
          });
        } else {
          setError("Email preference link is invalid or expired.");
        }
      } catch {
        setError("Unable to load email preferences.");
      }
    }
    void loadPrefs();
  }, [isPreferencesView, prefToken]);

  async function handleAcceptInvite(e: FormEvent) {
    e.preventDefault();
    try {
      await postJson("/api/auth/invite/accept", {
        token: inviteToken,
        password: invitePassword,
        turnstileToken: turnstileToken || undefined,
      });
      setInvitePassword("");
      setIsInviteView(false);
      window.history.replaceState(null, "", "/app/updates");
      setNotice("Account activated! Welcome to your Investor Portal.");
      await refreshState();
    } catch (err) {
      setTurnstileToken("");
      setTurnstileResetCounter((c) => c + 1);
      setError(err instanceof Error ? err.message : "Failed to accept invite");
    }
  }

  async function handleSavePreferences(e: FormEvent) {
    e.preventDefault();
    if (!prefState) return;
    try {
      await postJson("/api/email/preferences/update", {
        token: prefToken,
        investorUpdatesOptOut: prefState.investorUpdatesOptOut,
        marketingProspectsOptOut: prefState.marketingProspectsOptOut,
      });
      setNotice("Email preferences saved.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update preferences");
    }
  }

  async function postJson<T>(url: string, body: Record<string, unknown>): Promise<T> {
    setError(null);
    setNotice(null);
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const data = (await res.json().catch(() => ({}))) as { error?: string } & T;
    if (!res.ok) {
      throw new Error(data.error ?? `Request failed (${res.status})`);
    }
    return data;
  }

  async function handleSaveDomain(e: FormEvent) {
    e.preventDefault();
    try {
      const res = await postJson<{ nextInstruction: string }>("/api/setup/domain", {
        setupToken,
        canonicalDomain,
        firmName,
        ...(senderEmail.trim() ? { senderEmail: senderEmail.trim() } : {}),
      });
      setNotice(res.nextInstruction);
      await refreshState();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to save domain");
    }
  }

  async function handleVerifyRecoveryKit(e: FormEvent) {
    e.preventDefault();
    try {
      await postJson("/api/setup/verify-recovery-kit", {
        setupToken,
        masterKeyConfirmation: masterKeyConfirm,
      });
      setMasterKeyConfirm("");
      setNotice("Recovery Kit verified. Initialize TOTP MFA for your initial Sponsor Admin.");
      await refreshState();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Recovery Kit verification failed");
    }
  }

  async function handleInitTotp(e: FormEvent) {
    e.preventDefault();
    try {
      const res = await postJson<{ secretBase32: string; otpauthUri: string }>(
        "/api/setup/init-totp",
        { setupToken, adminEmail }
      );
      setTotpProvision(res);
      setNotice("Add this TOTP secret to your authenticator app, then enter the 6-digit code below.");
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to initialize TOTP");
    }
  }

  async function handleCompleteSetup(e: FormEvent) {
    e.preventDefault();
    try {
      const res = await postJson<{ recoveryCodes: string[]; reminders: string[] }>(
        "/api/setup/complete",
        {
          setupToken,
          adminEmail,
          adminFullName,
          adminPassword,
          totpCode,
          ...(turnstileToken ? { turnstileToken } : {}),
        }
      );
      setRecoveryCodes(res.recoveryCodes);
      setTurnstileResetCounter((c) => c + 1);
      setNotice("Setup complete and permanently locked. Save your recovery codes offline now.");
      await refreshState();
    } catch (err: unknown) {
      setTurnstileResetCounter((c) => c + 1);
      setError(err instanceof Error ? err.message : "Setup completion failed");
    }
  }

  async function handleLogin(e: FormEvent) {
    e.preventDefault();
    try {
      const res = await postJson<{ mfaRequired: boolean }>("/api/auth/login", {
        email: loginEmail,
        password: loginPassword,
        ...(turnstileToken ? { turnstileToken } : {}),
      });
      setLoginPassword("");
      setTurnstileResetCounter((c) => c + 1);
      setNotice(res.mfaRequired ? "Enter your MFA code to complete sign-in." : "Signed in.");
      await refreshState();
    } catch (err: unknown) {
      setTurnstileResetCounter((c) => c + 1);
      setError(err instanceof Error ? err.message : "Sign-in failed");
    }
  }

  async function handleForgotPasswordRequest(e: FormEvent) {
    e.preventDefault();
    try {
      const res = await postJson<{ message: string }>("/api/auth/password-reset/request", {
        email: forgotEmail,
        ...(turnstileToken ? { turnstileToken } : {}),
      });
      setTurnstileResetCounter((c) => c + 1);
      setNotice(res.message);
      setShowForgotPassword(false);
    } catch (err: unknown) {
      setTurnstileResetCounter((c) => c + 1);
      setError(err instanceof Error ? err.message : "Password reset request failed");
    }
  }

  async function handleResetConfirm(e: FormEvent) {
    e.preventDefault();
    try {
      await postJson("/api/auth/password-reset/confirm", {
        token: resetToken,
        newPassword: resetNewPassword,
      });
      setResetToken("");
      setResetNewPassword("");
      setIsResetConfirmView(false);
      window.history.replaceState(null, "", "/");
      setNotice("Password updated and all prior sessions signed out. Please sign in.");
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Password reset failed");
    }
  }

  async function handleMfaVerify(e: FormEvent) {
    e.preventDefault();
    try {
      await postJson("/api/auth/mfa/verify", { method: mfaMethod, code: mfaCode });
      setMfaCode("");
      setNotice("MFA verified.");
      await refreshState();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "MFA verification failed");
    }
  }

  async function handleRequestEmailOtp() {
    try {
      await postJson("/api/auth/step-up/request-email-otp", {});
      setNotice("Verification code sent to your email.");
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Unable to send email OTP");
    }
  }

  async function handleStepUpVerify(e: FormEvent) {
    e.preventDefault();
    if (!me) return;
    const method = me.allowedStepUpMethods.includes("totp") ? "totp" : "email_otp";
    try {
      await postJson("/api/auth/step-up/verify", { method, code: stepUpCode });
      setStepUpCode("");
      setNotice("Step-up security verification active for 15 minutes.");
      await refreshState();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Step-up verification failed");
    }
  }

  async function handleLogout() {
    try {
      await postJson("/api/auth/logout", {});
      setRecoveryCodes(null);
      await refreshState();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Logout failed");
    }
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="border-b border-slate-800/80 bg-slate-950/90">
        <div className="mx-auto flex max-w-5xl items-center justify-between px-6 py-4">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-emerald-500/15 text-emerald-400 ring-1 ring-emerald-500/30">
              <Building2 className="h-5 w-5" />
            </div>
            <div>
              <p className="text-sm font-semibold tracking-tight text-white">
                {status?.firmName ?? "CREInvestor"}
              </p>
              <p className="text-xs text-slate-400">
                {status?.canonicalDomain ?? "Single-Tenant Sponsor & Investor Platform"}
              </p>
            </div>
          </div>
          <div className="flex items-center gap-3">
            <div className="flex items-center gap-2 rounded-full border border-slate-800 bg-slate-900 px-3 py-1 text-xs">
              <span
                className={`h-2 w-2 rounded-full ${
                  status?.keyStatus === "key_mismatch"
                    ? "bg-rose-500"
                    : status?.setupCompleted
                      ? "bg-emerald-400"
                      : "bg-amber-400"
                }`}
              />
              <span className="text-slate-300">
                {status?.keyStatus === "key_mismatch"
                  ? "Key Mismatch (503)"
                  : status?.setupCompleted
                    ? "Secured & Active"
                    : "Setup Required"}
              </span>
            </div>
            {me && (
              <button
                type="button"
                onClick={handleLogout}
                className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
              >
                Sign Out
              </button>
            )}
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-5xl px-6 py-12">
        {status?.keyStatus === "key_mismatch" && (
          <div className="mb-8 flex items-start gap-3 rounded-xl border border-rose-500/40 bg-rose-500/10 p-5 text-sm text-rose-200">
            <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
            <div>
              <p className="font-semibold text-rose-100">
                503 Encryption Key Mismatch — Fail-Closed Protection Active
              </p>
              <p className="mt-1">
                Restore the matching ENCRYPTION_MASTER_KEY from your offline Recovery Kit before
                signing in or writing encrypted records.
              </p>
            </div>
          </div>
        )}

        {error && (
          <div className="mb-6 rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-200">
            {error}
          </div>
        )}
        {notice && (
          <div className="mb-6 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-4 py-3 text-sm text-emerald-200">
            {notice}
          </div>
        )}

        {recoveryCodes && (
          <section className="mb-8 rounded-xl border border-amber-500/30 bg-amber-500/10 p-6">
            <h2 className="text-base font-semibold text-amber-100">
              Save Your Single-Use Recovery Codes Now
            </h2>
            <p className="mt-1 text-xs text-amber-200/80">
              These codes are displayed once. Store them offline alongside your Recovery Kit.
            </p>
            <div className="mt-4 grid grid-cols-2 gap-2 font-mono text-xs text-amber-100 sm:grid-cols-5">
              {recoveryCodes.map((code) => (
                <div key={code} className="rounded bg-slate-950/70 px-2.5 py-1.5 text-center">
                  {code}
                </div>
              ))}
            </div>
          </section>
        )}

        {isResetConfirmView && (
          <section className="mx-auto max-w-md rounded-xl border border-slate-800 bg-slate-900/70 p-6">
            <h1 className="text-lg font-semibold text-white">Set New Password</h1>
            <p className="mt-1 text-sm text-slate-400">
              Your reset token was captured securely from the URL fragment. Enrolled MFA remains
              required on your next sign-in.
            </p>
            <form onSubmit={handleResetConfirm} className="mt-5 space-y-4">
              {!resetToken && (
                <input
                  type="password"
                  required
                  value={resetToken}
                  onChange={(e) => setResetToken(e.target.value)}
                  placeholder="Paste reset token"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                />
              )}
              <input
                type="password"
                required
                minLength={12}
                value={resetNewPassword}
                onChange={(e) => setResetNewPassword(e.target.value)}
                placeholder="New strong password (12+ chars)"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              />
              <button
                type="submit"
                className="w-full rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-emerald-400"
              >
                Update Password
              </button>
            </form>
          </section>
        )}

        {!isResetConfirmView && status && !status.setupCompleted && (
          <section className="mx-auto max-w-xl rounded-xl border border-slate-800 bg-slate-900/70 p-6">
            <div className="flex items-center gap-2 text-emerald-400">
              <KeyRound className="h-5 w-5" />
              <h1 className="text-lg font-semibold text-white">First-Run Setup Wizard</h1>
            </div>
            <p className="mt-1 text-sm text-slate-400">
              Step{" "}
              {status.setupStep === 0
                ? "1: Configure Canonical Domain"
                : "2–3: Recovery Kit, Turnstile Check & Sponsor Admin (on canonical domain)"}
            </p>

            <div className="mt-5 space-y-6">
              <div>
                <label className="block text-xs font-medium text-slate-300">
                  SETUP_TOKEN Secret
                </label>
                <input
                  type="password"
                  value={setupToken}
                  onChange={(e) => setSetupToken(e.target.value)}
                  placeholder="Paste your 32-byte SETUP_TOKEN"
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                />
              </div>

              {status.setupStep === 0 && (
                <form onSubmit={handleSaveDomain} className="space-y-4">
                  <div>
                    <label className="block text-xs font-medium text-slate-300">
                      Canonical Domain
                    </label>
                    <input
                      type="text"
                      required
                      value={canonicalDomain}
                      onChange={(e) => setCanonicalDomain(e.target.value)}
                      placeholder="creinvestor.app"
                      className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-300">Firm Name</label>
                    <input
                      type="text"
                      required
                      value={firmName}
                      onChange={(e) => setFirmName(e.target.value)}
                      placeholder="Your Real Estate Firm LLC"
                      className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-300">
                      Sender Email (optional, use dedicated subdomain e.g.
                      updates@updates.yourdomain.com)
                    </label>
                    <input
                      type="email"
                      value={senderEmail}
                      onChange={(e) => setSenderEmail(e.target.value)}
                      placeholder="updates@updates.creinvestor.app"
                      className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                    />
                  </div>
                  <button
                    type="submit"
                    className="w-full rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-emerald-400"
                  >
                    Save Canonical Domain
                  </button>
                </form>
              )}

              {status.setupStep === 1 && !status.recoveryKitConfirmed && (
                <form onSubmit={handleVerifyRecoveryKit} className="space-y-4">
                  <p className="text-xs text-slate-300">
                    Re-enter your <code className="text-emerald-300">ENCRYPTION_MASTER_KEY</code>{" "}
                    to prove you saved an offline Recovery Kit copy before activating encryption.
                  </p>
                  <input
                    type="password"
                    required
                    value={masterKeyConfirm}
                    onChange={(e) => setMasterKeyConfirm(e.target.value)}
                    placeholder="Re-enter ENCRYPTION_MASTER_KEY"
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                  />
                  <button
                    type="submit"
                    className="w-full rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-emerald-400"
                  >
                    Verify Offline Recovery Kit
                  </button>
                </form>
              )}

              {status.setupStep === 1 && status.recoveryKitConfirmed && (
                <div className="space-y-4">
                  <form onSubmit={handleInitTotp} className="space-y-3">
                    <label className="block text-xs font-medium text-slate-300">
                      Sponsor Admin Email
                    </label>
                    <input
                      type="email"
                      required
                      value={adminEmail}
                      onChange={(e) => setAdminEmail(e.target.value)}
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                    />
                    <button
                      type="submit"
                      className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-2 text-xs font-semibold text-emerald-300 hover:bg-emerald-500/20"
                    >
                      Generate Mandatory TOTP Secret
                    </button>
                  </form>

                  {totpProvision && (
                    <form
                      onSubmit={handleCompleteSetup}
                      className="space-y-3 border-t border-slate-800 pt-4"
                    >
                      <div className="rounded-lg bg-slate-950 p-3 font-mono text-xs text-emerald-300">
                        Secret: {totpProvision.secretBase32}
                      </div>
                      <input
                        type="text"
                        required
                        value={adminFullName}
                        onChange={(e) => setAdminFullName(e.target.value)}
                        placeholder="Admin Full Name"
                        className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                      />
                      <input
                        type="password"
                        required
                        minLength={12}
                        value={adminPassword}
                        onChange={(e) => setAdminPassword(e.target.value)}
                        placeholder="Strong Password (12+ chars)"
                        className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                      />
                      <input
                        type="text"
                        required
                        value={totpCode}
                        onChange={(e) => setTotpCode(e.target.value)}
                        placeholder="6-digit Authenticator Code"
                        className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                      />
                      <TurnstileWidget
                        siteKey={status.turnstileSiteKey}
                        action="setup"
                        onToken={setTurnstileToken}
                        resetSignal={turnstileResetCounter}
                      />
                      <button
                        type="submit"
                        className="w-full rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-emerald-400"
                      >
                        Create Sponsor Admin &amp; Lock Setup
                      </button>
                    </form>
                  )}
                </div>
              )}
            </div>
          </section>
        )}

        {isPublicDealsView && status?.setupCompleted && (
          <PublicDealRoomView
            initialSlug={publicDealSlug}
            turnstileSiteKey={status.turnstileSiteKey}
            onExitToLogin={() => {
              window.history.pushState(null, "", "/");
              setIsPublicDealsView(false);
            }}
          />
        )}

        {!isPublicDealsView && !isResetConfirmView && !isInviteView && !isPreferencesView && !isEmailChangeView && status?.setupCompleted && !me && !showForgotPassword && (
          <section className="mx-auto max-w-md rounded-xl border border-slate-800 bg-slate-900/70 p-6">
            <h1 className="text-lg font-semibold text-white">Sign In</h1>
            <p className="mt-1 text-sm text-slate-400">
              Unified Sponsor &amp; Investor sign-in for {status.firmName}.
            </p>
            <form onSubmit={handleLogin} className="mt-5 space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-300">Email</label>
                <input
                  type="email"
                  required
                  value={loginEmail}
                  onChange={(e) => setLoginEmail(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300">Password</label>
                <input
                  type="password"
                  required
                  value={loginPassword}
                  onChange={(e) => setLoginPassword(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                />
              </div>
              <TurnstileWidget
                siteKey={status.turnstileSiteKey}
                action="login"
                onToken={setTurnstileToken}
                resetSignal={turnstileResetCounter}
              />
              <button
                type="submit"
                className="w-full rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-emerald-400"
              >
                Continue
              </button>
            </form>
            {isWebAuthnSupported() && (
              <button
                type="button"
                onClick={() => void handlePasskeyLogin()}
                className="mt-3 flex w-full items-center justify-center gap-2 rounded-lg border border-slate-700 bg-slate-950 px-4 py-2 text-xs font-semibold text-slate-200 hover:bg-slate-800"
              >
                <KeyRound className="h-3.5 w-3.5 text-emerald-400" />
                Sign in with Passkey
              </button>
            )}
            <button
              type="button"
              onClick={() => {
                setTurnstileToken("");
                setTurnstileResetCounter((c) => c + 1);
                setShowForgotPassword(true);
              }}
              className="mt-4 text-xs text-emerald-400 hover:underline"
            >
              Forgot your password?
            </button>
          </section>
        )}

        {!isResetConfirmView && status?.setupCompleted && !me && showForgotPassword && (
          <section className="mx-auto max-w-md rounded-xl border border-slate-800 bg-slate-900/70 p-6">
            <h1 className="text-lg font-semibold text-white">Reset Password</h1>
            <p className="mt-1 text-sm text-slate-400">
              We&apos;ll send a single-use reset link if an account exists for your email.
            </p>
            <form onSubmit={handleForgotPasswordRequest} className="mt-5 space-y-4">
              <input
                type="email"
                required
                value={forgotEmail}
                onChange={(e) => setForgotEmail(e.target.value)}
                placeholder="you@example.com"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              />
              <TurnstileWidget
                siteKey={status.turnstileSiteKey}
                action="password_reset"
                onToken={setTurnstileToken}
                resetSignal={turnstileResetCounter}
              />
              <button
                type="submit"
                className="w-full rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-emerald-400"
              >
                Send Reset Link
              </button>
            </form>
            <button
              type="button"
              onClick={() => {
                setTurnstileToken("");
                setTurnstileResetCounter((c) => c + 1);
                setShowForgotPassword(false);
              }}
              className="mt-4 text-xs text-slate-400 hover:underline"
            >
              Back to Sign In
            </button>
          </section>
        )}

        {!isResetConfirmView && me && !me.mfaVerified && (
          <section className="mx-auto max-w-md rounded-xl border border-slate-800 bg-slate-900/70 p-6 space-y-4">
            <div>
              <h1 className="text-lg font-semibold text-white">Two-Factor Authentication</h1>
              <p className="mt-1 text-sm text-slate-400">
                {me.user.totpLocked
                  ? "TOTP is locked after repeated failed attempts. Enter a single-use recovery code to unlock."
                  : `Complete second-factor verification for ${me.user.email}.`}
              </p>
            </div>
            {(me.allowedStepUpMethods.includes("passkey") || (me.user.passkeyCount ?? 0) > 0) &&
              isWebAuthnSupported() && (
                <button
                  type="button"
                  onClick={() => void handlePasskeyStepUp()}
                  className="flex w-full items-center justify-center gap-2 rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-emerald-400"
                >
                  <KeyRound className="h-4 w-4" />
                  Verify with Passkey
                </button>
              )}
            {me.user.totpEnabled && (
            <form onSubmit={handleMfaVerify} className="space-y-4">
              <div className="flex gap-2 text-xs">
                {!me.user.totpLocked && (
                  <button
                    type="button"
                    onClick={() => setMfaMethod("totp")}
                    className={`rounded-lg px-3 py-1.5 font-medium ${
                      mfaMethod === "totp"
                        ? "bg-emerald-500 text-slate-950"
                        : "border border-slate-700 text-slate-300"
                    }`}
                  >
                    Authenticator (TOTP)
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => setMfaMethod("recovery_code")}
                  className={`rounded-lg px-3 py-1.5 font-medium ${
                    mfaMethod === "recovery_code"
                      ? "bg-emerald-500 text-slate-950"
                      : "border border-slate-700 text-slate-300"
                  }`}
                >
                  Recovery Code
                </button>
              </div>
              <input
                type="text"
                required
                value={mfaCode}
                onChange={(e) => setMfaCode(e.target.value)}
                placeholder={mfaMethod === "totp" ? "6-digit code" : "XXXX-XXXX-XXXX-XXXX"}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              />
              <button
                type="submit"
                className="w-full rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-emerald-400"
              >
                Verify &amp; Enter Portal
              </button>
            </form>
            )}
          </section>
        )}

        {isInviteView && (
          <section className="mx-auto max-w-md rounded-xl border border-slate-800 bg-slate-900/70 p-6">
            <h1 className="text-lg font-semibold text-white">Accept Investor Portal Invite</h1>
            <p className="mt-1 text-sm text-slate-400">
              Choose a strong password (12+ characters) to activate your portal account.
            </p>
            <form onSubmit={handleAcceptInvite} className="mt-5 space-y-4">
              <input
                type="password"
                required
                minLength={12}
                value={invitePassword}
                onChange={(e) => setInvitePassword(e.target.value)}
                placeholder="New password (min 12 chars)"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              />
              <TurnstileWidget
                siteKey={status?.turnstileSiteKey ?? null}
                action="invite_accept"
                onToken={setTurnstileToken}
                resetSignal={turnstileResetCounter}
              />
              <button
                type="submit"
                className="w-full rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-emerald-400"
              >
                Activate Account
              </button>
            </form>
          </section>
        )}

        {isPreferencesView && (
          <section className="mx-auto max-w-md rounded-xl border border-slate-800 bg-slate-900/70 p-6 space-y-4">
            <h1 className="text-lg font-semibold text-white">Email Preferences</h1>
            {prefState ? (
              <form onSubmit={handleSavePreferences} className="space-y-4 text-sm text-slate-200">
                <p className="text-xs text-slate-400">Preferences for {prefState.maskedEmail}</p>
                <label className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={prefState.investorUpdatesOptOut}
                    onChange={(e) =>
                      setPrefState((p) => (p ? { ...p, investorUpdatesOptOut: e.target.checked } : p))
                    }
                  />
                  Opt out of Investor Update emails
                </label>
                <label className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={prefState.marketingProspectsOptOut}
                    onChange={(e) =>
                      setPrefState((p) =>
                        p ? { ...p, marketingProspectsOptOut: e.target.checked } : p
                      )
                    }
                  />
                  Opt out of Prospect / New Offering emails
                </label>
                <button
                  type="submit"
                  className="w-full rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-slate-950"
                >
                  Save Preferences
                </button>
              </form>
            ) : (
              <p className="text-xs text-slate-400">Loading preferences...</p>
            )}
            <button
              type="button"
              onClick={() => {
                setIsPreferencesView(false);
                window.history.replaceState(null, "", "/");
              }}
              className="text-xs text-slate-400 hover:underline"
            >
              Return to Sign In
            </button>
          </section>
        )}

        {isEmailChangeView && (
          <section className="mx-auto max-w-md rounded-xl border border-slate-800 bg-slate-900/70 p-6 space-y-4">
            <h1 className="text-lg font-semibold text-white">Email Address Confirmation</h1>
            <p className="text-xs text-slate-300">
              {emailChangeStatus ?? "Verifying confirmation link..."}
            </p>
            <button
              type="button"
              onClick={() => {
                setIsEmailChangeView(false);
                window.history.replaceState(null, "", "/");
                void refreshState();
              }}
              className="rounded-lg bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950"
            >
              Return to Sign In
            </button>
          </section>
        )}

        {!isPublicDealsView && !isResetConfirmView && !isInviteView && !isPreferencesView && !isEmailChangeView && me && me.mfaVerified && (
          <section className="space-y-8">
            <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-emerald-500/20 bg-emerald-500/5 px-5 py-4 print:hidden">
              <div className="flex items-center gap-3">
                <ShieldCheck className="h-5 w-5 text-emerald-400" />
                <div>
                  <p className="text-sm font-semibold text-white">
                    Signed in as {me.user.fullName} ({me.user.role})
                  </p>
                  <p className="text-xs text-slate-400">
                    MFA verified · Step-up{" "}
                    {me.stepUpValid ? "active (15m window)" : "required for sensitive actions"}
                  </p>
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {(me.user.role === "sponsor_admin" || me.user.role === "sponsor_member") && (
                  <div className="inline-flex rounded-lg border border-slate-700 bg-slate-950 p-0.5 text-xs">
                    <button
                      type="button"
                      onClick={() => setPortalViewMode("sponsor")}
                      className={`rounded-md px-2.5 py-1 font-medium ${
                        portalViewMode === "sponsor"
                          ? "bg-emerald-500 text-slate-950"
                          : "text-slate-300 hover:text-white"
                      }`}
                    >
                      Sponsor View
                    </button>
                    <button
                      type="button"
                      onClick={() => setPortalViewMode("investor")}
                      className={`rounded-md px-2.5 py-1 font-medium ${
                        portalViewMode === "investor"
                          ? "bg-emerald-500 text-slate-950"
                          : "text-slate-300 hover:text-white"
                      }`}
                    >
                      Investor View
                    </button>
                  </div>
                )}
                {!me.stepUpValid && (
                  <form onSubmit={handleStepUpVerify} className="flex flex-wrap items-center gap-2">
                    {me.allowedStepUpMethods.includes("passkey") && isWebAuthnSupported() && (
                      <button
                        type="button"
                        onClick={() => void handlePasskeyStepUp()}
                        className="inline-flex items-center gap-1 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-1.5 text-xs font-semibold text-emerald-300 hover:bg-emerald-500/20"
                      >
                        <KeyRound className="h-3.5 w-3.5" /> Verify with Passkey
                      </button>
                    )}
                    {me.allowedStepUpMethods.includes("email_otp") && (
                      <button
                        type="button"
                        onClick={handleRequestEmailOtp}
                        className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800"
                      >
                        Send Email OTP
                      </button>
                    )}
                    {(me.allowedStepUpMethods.includes("totp") ||
                      me.allowedStepUpMethods.includes("email_otp")) && (
                      <>
                        <input
                          type="text"
                          required
                          value={stepUpCode}
                          onChange={(e) => setStepUpCode(e.target.value)}
                          placeholder={
                            me.allowedStepUpMethods.includes("totp")
                              ? "6-digit TOTP"
                              : "6-digit Email OTP"
                          }
                          className="w-36 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
                        />
                        <button
                          type="submit"
                          className="rounded-lg bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
                        >
                          Step-Up Verify
                        </button>
                      </>
                    )}
                  </form>
                )}
              </div>
            </div>

            {(me.user.role === "sponsor_admin" || me.user.role === "sponsor_member") &&
            portalViewMode === "sponsor" ? (
              <CrmWorkspace userRole={me.user.role} stepUpValid={me.stepUpValid} />
            ) : (
              <InvestorPortal />
            )}
          </section>
        )}
      </main>
    </div>
  );
}
