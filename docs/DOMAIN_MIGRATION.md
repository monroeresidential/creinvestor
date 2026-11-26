# Custom Domain Setup, Migration & Break-Glass Recovery Runbook

Every CREInvestor instance serves one sponsor on a single canonical domain (e.g., `creinvestor.app` or `investors.yourfirm.com`). Canonical URLs and WebAuthn Relying Party IDs are **never** derived from incoming `Host` headers.

## Initial Domain Handoff (Deploy to Cloudflare)

1. Deploy the Worker via the Deploy to Cloudflare button and open the temporary `*.workers.dev` URL.
2. Enter `SETUP_TOKEN` in **Step 1** of the Setup Wizard to save your canonical domain (if mistyped, re-submit Step 1 with `SETUP_TOKEN` before setup completes).
3. Attach that Custom Domain in Cloudflare Dashboard → **Workers & Pages → Settings → Domains & Routes → Add Custom Domain**.
4. Open `https://<your-canonical-domain>` to complete **Steps 2–3** (Recovery Kit verification, Turnstile verification, initial `sponsor_admin` account, mandatory TOTP 2FA).
5. Delete `SETUP_TOKEN` (`npx wrangler secret delete SETUP_TOKEN`) and commit `"workers_dev": false` in `wrangler.jsonc`.

## Migrating an Existing Instance to a New Domain

Changing the canonical domain affects:
- **CSRF Origin allowlist** (enforced from `firm_settings.canonical_domain`).
- **Cloudflare Turnstile** (add the new hostname to your Turnstile widget before switching).
- **Cloudflare Email Service** (onboard `updates.<new-domain>` and disable Email Preview).
- **WebAuthn Passkeys** (Passkeys are bound to the RP ID of the original domain).
- **In-flight email links** (existing password-reset/invite `#token=` links still point to the old domain).

### Migration Checklist
1. Add the new Custom Domain in Cloudflare Workers and add the new hostname to your Turnstile widget.
2. Onboard `updates.<new-domain>` in Cloudflare Email Service (and turn Email Preview OFF).
3. Update `canonicalDomain` via `PATCH /api/admin/security/settings` (requires `sponsor_admin` + step-up MFA).
4. Notify investors with enrolled Passkeys: either re-enroll Passkeys on the new domain via TOTP / Email-OTP step-up, or publish a `.well-known/webauthn` Related Origin Requests file on the new domain while keeping the old domain owned.
5. Update `securityContactEmail` if needed so `/.well-known/security.txt` advertises the new `Canonical:` URL.

## Break-Glass Recovery (CLI)

If a misconfigured Turnstile override or premature `canonicalDomain` change locks administrators out of signing in:

```bash
# Clear D1 Turnstile override so the Worker falls back to TURNSTILE_SITE_KEY / TURNSTILE_SECRET_KEY secrets:
npx wrangler d1 execute DB --remote --command \
  "UPDATE firm_settings SET turnstile_site_key = NULL, turnstile_secret_key_enc = NULL, turnstile_secret_key_version = NULL WHERE id = 'default';"

# Revert canonical_domain back to a live attached domain:
npx wrangler d1 execute DB --remote --command \
  "UPDATE firm_settings SET canonical_domain = 'creinvestor.app' WHERE id = 'default';"
```
