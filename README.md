# CREInvestor

Open-source, single-tenant commercial real estate (CRE) sponsor CRM, investor update hub, and encrypted K-1 / tax document portal built 100% on Cloudflare.

Hosted reference instance: **`creinvestor.app`** · Documentation: **[User & Developer Docs](https://docs.monroeresidential.com/)** (hosted on Cloudflare Workers Static Assets; source in [`website/`](./website))

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/monroeresidential/creinvestor)

---

## Requirements

- **Cloudflare Workers Paid Plan (Required)**: Needed for Cloudflare Email Service sending to arbitrary investor email addresses, Cloudflare Queues, Durable Objects, and Argon2id password hashing CPU budgets.
- A custom domain managed in **Cloudflare DNS** on the same Cloudflare account (e.g., `creinvestor.app` or `investors.yourfirm.com`).

## Cloudflare Services Used

- **Workers + Static Assets** (`@cloudflare/vite-plugin`, React 19, Hono)
- **D1** (SQLite relational database with automatic migrations on deploy)
- **R2** (strictly private object storage with application-level chunked AES-256-GCM envelope encryption)
- **Cloudflare Email Service** (`send_email` binding + optional inbound `email()` handler)
- **Cloudflare Queues** (`EMAIL_QUEUE` + `EMAIL_DLQ` for reliable bulk update & notification delivery)
- **Durable Objects** (`SecurityLimiter` for progressive auth rate limiting & challenges; `AuditSequencer` for serialized HMAC hash-chained audit logs)
- **KV** (`APP_CACHE` for public firm branding config cache only — never sessions)
- **Turnstile** (bot protection on auth & public forms)
- **Cron Triggers** (deferred email retry, session cleanup, audit anchoring, and scheduled JSONL D1 backups to locked R2)

---

## One-Click Deployment (Deploy to Cloudflare)

1. Click **Deploy to Cloudflare**. Cloudflare will create a new repository in your GitHub account, auto-provision D1, R2, KV, Queues, and Durable Objects from [`wrangler.jsonc`](./wrangler.jsonc), and prompt you for the required secrets listed in [`.dev.vars.example`](./.dev.vars.example).
2. Generate strong 32-byte random secrets locally before pasting them into the deploy wizard:
   ```bash
   # Master encryption key — SAVE AN OFFLINE RECOVERY KIT COPY!
   # Losing this key makes all encrypted K-1s and tax documents unrecoverable.
   openssl rand -base64 32

   # One-time setup wizard token
   openssl rand -base64 32
   ```
3. Provide your Cloudflare **Turnstile** site & secret keys (Cloudflare Dashboard → Turnstile → Add widget for your custom domain). Never use Cloudflare's published `1x...`/`2x...`/`3x...` test keys in production.
4. **Domain-First Setup**:
   - Open your newly deployed Worker and enter `SETUP_TOKEN` to save your canonical custom domain.
   - Attach that Custom Domain to the Worker in Cloudflare Dashboard → Workers & Pages → Settings → Domains & Routes.
   - Complete the remaining setup steps (Recovery Kit key re-entry verification, initial Sponsor Admin account, mandatory TOTP 2FA) on your canonical custom domain.
5. **Lock Down `workers.dev` and Delete `SETUP_TOKEN`**:
   - Delete the `SETUP_TOKEN` secret from your Worker settings in Cloudflare Dashboard.
   - In your repository's `wrangler.jsonc`, change `"workers_dev": true` to `"workers_dev": false` and commit so future deploys never re-enable the `*.workers.dev` URL.

> **First CLI-only deploy (without the Deploy button):** Run `npx wrangler deploy` once first (or create the D1 database with `npx wrangler d1 create creinvestor-db`) so the remote D1 database exists before running `npm run deploy` (which applies D1 migrations before deploying).

---

## Cloudflare Email Service Setup (Important)

The Deploy button binds `EMAIL`, but you must onboard a sending domain in Cloudflare Dashboard → **Compute → Email Service → Email Sending**:

1. **Use a dedicated sending subdomain** (e.g., `updates.yourfirm.com`). Onboarding a domain without a DMARC record creates `_dmarc p=reject`, which can interfere with corporate mail (like Google Workspace) if done on the apex domain.
2. **Turn Email Preview OFF** in Cloudflare Email Service settings. By default, Cloudflare keeps sent email bodies in dashboard Activity logs for ~7 days. Turning Email Preview off ensures investor communications are not retained in a second store.
3. **Optional Inbound Replies**: Use a separate subdomain (e.g., `reply.yourfirm.com`) for Cloudflare Email Routing so its MX records do not conflict with your apex Workspace/M365 MX records (avoids Error 2008).

---

## Production Hardening Checklist (Required for Tax Return Data)

Because your GitHub repository deploys directly to a Worker with access to `ENCRYPTION_MASTER_KEY`, D1, and R2:

- [ ] **GitHub Branch Protection**: Protect `main` with required pull request reviews and disable force pushes.
- [ ] **Disable Non-Production Builds**: In Cloudflare Workers Builds, disable automatic builds for non-production branches (`preview_urls: false` is already set in `wrangler.jsonc`).
- [ ] **Cloudflare Account Security**: Enforce hardware security key 2FA and least-privilege roles on your Cloudflare account.
- [ ] **R2 Bucket Lock**: Configure R2 Bucket Lock retention rules on `enc/` (tax retention period), `audit-anchors/`, and `backups/` prefixes.
- [ ] **Disable `workers_dev` & Delete `SETUP_TOKEN`**: Commit `"workers_dev": false` in `wrangler.jsonc` and delete `SETUP_TOKEN` once setup completes.
- [ ] **Disable Email Preview**: Verify Email Preview is disabled in Cloudflare Email Service.
- [ ] **Configure Security Contact**: Set your firm's security contact email in Firm Settings so `/.well-known/security.txt` advertises your own disclosure contact.
- [ ] **Optional HSTS Preload**: Default HSTS is `max-age=63072000` (without `includeSubDomains` or `preload`) so apex-domain deployments do not unexpectedly force HTTPS on unrelated subdomains. Opt into `includeSubDomains; preload` via Cloudflare SSL/TLS Edge Certificates if all subdomains are HTTPS-only.
- [ ] **Verify Lockfile Installs**: Keep `package-lock.json` committed and build with `npm ci`.

---

## Receiving Security Updates (Upstream Sync)

Because **Deploy to Cloudflare** creates a new independent repository in your GitHub account (not a GitHub fork), pull upstream security updates with Git:

```bash
git remote add upstream https://github.com/monroeresidential/creinvestor.git
git fetch upstream
git checkout main
git merge upstream/main
npm ci
npm test
git push origin main
```

---

## Documentation (Docusaurus)

Full **User Guides** (deployment, CRM, K-1 tax center, LP portal, deal rooms, waterfalls, capital calls, MCP & webhooks) and **Developer / Operator Docs** (architecture, cryptography & test vectors, RBAC policy manifest, API/OAuth/MCP reference, database schema, key rotation & backups) live in [`website/`](./website):

```bash
cd website
npm ci
npm start        # local Docusaurus dev server
npm run build    # production static build
```

---

## Local Development

```bash
cp .dev.vars.example .dev.vars
```

Populate `.dev.vars` (gitignored) with freshly generated random keys and local-only settings:

```ini
ENCRYPTION_MASTER_KEY=<output of: openssl rand -base64 32>
SETUP_TOKEN=<output of: openssl rand -base64 32>
# Cloudflare Turnstile always-pass test keys (rejected outside localhost)
TURNSTILE_SITE_KEY=1x00000000000000000000AA
TURNSTILE_SECRET_KEY=1x0000000000000000000000000000000AA
# Only honored when request hostname is localhost or 127.0.0.1
DEV_ALLOW_LOCALHOST=true
```

Then install, apply local D1 migrations, and run the dev server:

```bash
npm ci
npm run db:migrations:local
npm run dev
```

Run verification checks:

```bash
npm run typecheck
npm test
```
