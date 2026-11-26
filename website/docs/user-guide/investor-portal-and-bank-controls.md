---
id: investor-portal-and-bank-controls
title: Investor Portal, Passkeys & Bank Controls
sidebar_position: 6
---

# Investor Portal, Passkeys & Bank Payout Controls

Limited Partners access their own clean, mobile-friendly **Investor Portal** (`/app/*`). Sponsor users who also invest in their own deals can toggle between the **Sponsor Workspace** and **Investor Portal** with the built-in view switcher.

## LP Portal Sections

- **My Investments (`/app/my-investments`)**: Portfolio summary across all authorized profiles (committed capital, net funded capital, total distributions, and offering breakdown).
- **Distribution History (`/app/distribution-history`)**: Filterable ledger of posted contributions, distributions, and returns of capital with **formula-safe CSV export** and **printable PDF statement** view.
- **Investment Profile (`/app/investment-profile`)**: View entity details, masked TIN last-4, mailing address, distribution preferences, **Payout Bank Accounts**, and **Profile Sharing** (invite co-signers or CPAs).
- **My Account (`/app/my-account`)**: Manage **WebAuthn Passkeys**, **TOTP 2FA**, **Active Sessions** (revoke any device), **Dual-Confirmed Email Changes**, and email notification preferences.
- **Contact Sponsor (`/app/contact-sponsor`)**: Send inquiries directly to the sponsor team.

## WebAuthn Passkeys

- Investors and sponsors can enroll hardware security keys, Touch ID, Face ID, or Windows Hello Passkeys bound strictly to the instance's **canonical domain RP ID** (never `*.workers.dev`).
- Passkeys work for **passwordless login**, **MFA verification**, and **step-up authentication**.
- Clone detection enforces monotonic WebAuthn authenticator `sign_count` increments atomically in D1.

## Payout Bank Account Fraud Controls

Wire and ACH diversion is one of the highest-impact fraud threats in commercial real estate. CREInvestor enforces **four layers of protection** on every bank account change:

1. **Strongest-Factor Step-Up Required**: Adding, editing, or disabling a bank account always requires recent step-up verification.
2. **Immediate Multi-Party Alerts**: Every bank change immediately emails **both** the investor's email on file **and** every active `sponsor_admin` (showing only masked account last-4, never full numbers).
3. **Mandatory Cooling-Off Hold** *(default 72 hours, configurable 24–720 hours)*: Newly added or modified bank accounts are automatically ineligible for distribution release until the cooling-off period expires **and** sponsor verification is complete.
4. **Permanent Dual Control for Staff-Entered & Recovered Accounts**:
   - Any bank account entered or edited by a sponsor staff member — or entered by an investor/co-signer whose account was previously recovered by a sponsor admin (tracked in an append-only `user_admin_recoveries` ledger) — **cannot be verified by the same admin**. A **second independent `sponsor_admin`** must verify it (`verified_by !== entered_by`), and verification uses optimistic concurrency (`version` + `updatedAt` + `accountLast4`) so details cannot change mid-review.

:::tip Mailing Address Cooling-Off for Check Payouts
If an investor receives distributions by physical **check**, changing their profile mailing address or switching to `check` triggers the same step-up verification, dual alerts, and mandatory cooling-off hold before check payouts can be released.
:::

## Dual-Confirmed Email Changes & Inbound Replies

- **Self-Service Email Change**: Requires step-up MFA and sends separate `#token=` verification links to **both** the old email address and the new email address before the login email changes.
- **Sponsor-Assisted Email Recovery**: Only a step-up-verified `sponsor_admin` can recover a locked-out investor's email (never their own or another admin's), which alerts all sponsor admins and permanently records the recovery for bank dual-control.
- **Optional Inbound Reply Subdomain**: When configured on `reply.yourfirm.com`, investors can reply directly to update emails; the Worker validates Cloudflare's `Authentication-Results` DMARC/SPF+DKIM alignment before logging the reply into the CRM activity timeline.
