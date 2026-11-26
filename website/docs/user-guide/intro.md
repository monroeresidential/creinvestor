---
id: intro
title: Platform Overview
sidebar_position: 1
---

# Welcome to CREInvestor

**CREInvestor** is an open-source, single-tenant commercial real estate (CRE) sponsor platform built 100% on Cloudflare. Every real estate sponsor deploys their own isolated instance on their own Cloudflare account — with zero shared multi-tenant database holding investor Social Security numbers, EINs, bank routing details, or Schedule K-1 tax returns.

## Core Capabilities

- **Investor CRM & Core Ledger** — Manage leads, prospects, active investors, multi-entity investor profiles (LLC, Trust, SDIRA, Individual, Joint), accreditation records, tags, custom fundraising pipelines, tasks, activity logs, offerings, holdings, and posted transactions.
- **Investor Updates & Encrypted Vault** — Compose rich sanitized updates, send bulk email reliably via Cloudflare Email Service + Queues/DLQ with one-click unsubscribe and preference centers, and store offering documents encrypted in private R2 with in-browser PDF preview.
- **K-1 Tax Center & CPA Access** — Bulk-upload K-1 PDFs with browser-side hint matching and mandatory human confirmation, enforce step-up MFA on every tax download, grant scoped `cpa_tax_only` access, and generate historical Fair Market Value (FMV) letters.
- **Investor Portal, Passkeys & Bank Controls** — Give Limited Partners (LPs) a dedicated portal for investments, distribution history (CSV & printable PDF), WebAuthn Passkeys, encrypted bank details with dual-control + cooling-off payout holds, dual-confirmed email changes, and optional inbound email replies.
- **506(b) & 506(c) Deal Rooms** — Publish private invite-only 506(b) deal rooms or public 506(c) marketing pages with opt-in document allowlists, encrypted photo galleries, custom tabs, soft commitments/waitlists with accredited attestation, and Offering Insights analytics.
- **Multi-Tier Waterfalls, Capital Calls & Distributions** — Run exact integer-cent European or American waterfalls with mid-fund versioning, immutable finalization, CPA CSV exports, commitment-weighted capital calls, and fraud-controlled distribution batches.
- **Read-Only OAuth 2.1 MCP & Signed Webhooks** — Connect AI assistants safely via scoped read-only OAuth 2.1 PKCE MCP endpoints (never exposing TINs, bank details, or tax documents) and sync CRM/ledger events via HMAC-SHA256 webhooks.

## User Roles & Access Boundaries

| Role | Who It Is For | Key Capabilities |
| --- | --- | --- |
| **`sponsor_admin`** | Managing Principals, CFO, Head of IR | Full sponsor workspace access, TIN set/reveal, waterfall finalization, distribution execution & fraud-hold release, bank dual-control verification, key rotation, backups, MCP tokens, and webhooks (sensitive actions require recent **step-up MFA**). |
| **`sponsor_member`** | IR Associates, Analysts, Asset Managers | Manage contacts, profiles, pipelines, tasks, updates, general docs, deal rooms, draft waterfall calculations, and offerings. Cannot reveal full TINs, finalize waterfalls, execute payouts, or alter security settings. |
| **`investor`** | Limited Partners (LPs) & Co-Signers | Access only their own or shared investor profiles in the LP Portal (`/app/*`), view investments & distributions, download their own K-1s (with step-up), manage Passkeys & bank details, and view authorized deal rooms. |
| **`cpa_tax_only`** | External CPAs & Tax Advisors | Strictly scoped to shared profiles' tax documents (K-1s, 1099s, FMV letters) and tax requests only — zero access to CRM notes, deal rooms, bank details, or non-tax documents. |

## Strongest-Factor Step-Up Verification

Sensitive operations — such as downloading a K-1, revealing an investor TIN, updating payout bank details, finalizing a waterfall run, or executing a distribution batch — require **step-up authentication** within the last 10 minutes. CREInvestor always requires the **strongest enrolled factor** on your account:

1. **WebAuthn Passkey or TOTP Authenticator App** (if enrolled — Email OTP cannot downgrade a Passkey/TOTP-protected account).
2. **Direct Email OTP** (only available to investors who have not yet enrolled a Passkey or TOTP app).
