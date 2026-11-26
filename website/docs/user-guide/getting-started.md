---
id: getting-started
title: Getting Started & Deployment
sidebar_position: 2
---

# Getting Started & One-Click Deployment

CREInvestor is designed for **single-tenant self-hosting**: each sponsor runs their own Worker, D1 database, private R2 bucket, Queues, Durable Objects, and custom domain inside their own Cloudflare account.

## Prerequisites

1. **Cloudflare Workers Paid Plan** — Required for Cloudflare Email Service sending to arbitrary investor addresses, Cloudflare Queues, Durable Objects, and Argon2id password hashing CPU budgets.
2. **Custom Domain on Cloudflare DNS** — e.g., `investors.yourfirm.com` or `creinvestor.app`.
3. **Cloudflare Turnstile Widget** — Create a widget in **Cloudflare Dashboard → Turnstile** configured for your custom domain (never use test keys in production).

## Step 1: Generate Your Offline Secrets First

Before clicking deploy, generate two cryptographically random 32-byte base64 secrets locally:

```bash
# 1. Master Encryption Key (ENCRYPTION_MASTER_KEY)
# CRITICAL: Print or store this in an offline Recovery Kit!
# Losing this key makes all encrypted K-1s, TINs, and bank accounts unrecoverable.
openssl rand -base64 32

# 2. One-Time Setup Wizard Token (SETUP_TOKEN)
openssl rand -base64 32
```

:::danger Save Your Recovery Kit Offline
Store `ENCRYPTION_MASTER_KEY` (labeled `v1`) in at least two offline or hardware-protected locations (such as a team password vault and a physical safe). The Setup Wizard will require you to re-enter this key to confirm you saved it before finishing setup.
:::

## Step 2: Click Deploy to Cloudflare

1. Click **[Deploy to Cloudflare](https://deploy.workers.cloudflare.com/?url=https://github.com/monroeresidential/creinvestor)**.
2. Cloudflare will create an independent repository in your GitHub account, provision D1 (`creinvestor-db`), private R2 (`creinvestor-docs`), KV (`APP_CACHE`), Queues (`EMAIL_QUEUE` / `EMAIL_DLQ`), and Durable Objects (`SecurityLimiter` / `AuditSequencer`), and prompt you for:
   - `ENCRYPTION_MASTER_KEY`
   - `SETUP_TOKEN`
   - `TURNSTILE_SITE_KEY`
   - `TURNSTILE_SECRET_KEY`

## Step 3: Domain-First Setup Wizard

1. Open your freshly deployed `*.workers.dev` URL and enter `SETUP_TOKEN` in **Step 1** to configure your **Canonical Domain** (e.g., `investors.yourfirm.com`), Firm Name, and Sender Email.
2. Attach your Custom Domain in **Cloudflare Dashboard → Workers & Pages → Settings → Domains & Routes → Add Custom Domain**.
3. Open `https://<your-canonical-domain>` to complete **Steps 2–3**:
   - Re-enter `ENCRYPTION_MASTER_KEY` to verify your offline Recovery Kit.
   - Create the initial **`sponsor_admin`** account and enroll mandatory **TOTP 2FA** (save your single-use recovery codes!).

## Step 4: Configure Cloudflare Email Service

In **Cloudflare Dashboard → Compute → Email Service → Email Sending**:

1. **Use a dedicated sending subdomain** (e.g., `updates.yourfirm.com`) rather than your apex corporate domain so DMARC records do not disrupt Google Workspace or Microsoft 365.
2. **Disable Email Preview** in Cloudflare Email Service settings so sent email bodies are not retained in Cloudflare dashboard activity logs.
3. *(Optional)* For LP email replies, configure **Cloudflare Email Routing** on a separate subdomain (e.g., `reply.yourfirm.com`) pointing to your Worker.

## Step 5: Post-Setup Production Hardening Checklist

- [ ] **Delete `SETUP_TOKEN`** from your Worker secrets (`npx wrangler secret delete SETUP_TOKEN` or via Dashboard).
- [ ] **Disable `workers.dev`**: Set `"workers_dev": false` in `wrangler.jsonc` and commit to your repo so `*.workers.dev` stays permanently closed.
- [ ] **Enable R2 Bucket Lock** (WORM retention) on your private `creinvestor-docs` bucket for `enc/` (7 years), `audit-anchors/` (7 years), and `backups/` (1–7 years).
- [ ] **Protect `main` on GitHub** with required PR reviews and disable non-production Workers Builds branches (`preview_urls` is already `false`).
- [ ] **Set your Security Contact Email** in **Admin Security → Firm Settings** so `/.well-known/security.txt` publishes your firm's disclosure contact.
- [ ] **Enforce Hardware 2FA** on your Cloudflare account.
