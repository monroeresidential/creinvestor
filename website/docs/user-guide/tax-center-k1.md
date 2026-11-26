---
id: tax-center-k1
title: K-1 Tax Center & CPA Access
sidebar_position: 5
---

# K-1 Tax Center & CPA Access

Tax season is the highest-risk workflow for any real estate sponsor. CREInvestor's **K-1 Tax Center** is built so untrusted PDFs are **never parsed on the server**, every investor match requires **explicit human confirmation**, and every download is protected by **step-up MFA** and a tamper-evident audit log.

## Bulk K-1 Upload & Browser-Side Hint Matching

1. Open **Tax Center** in the Sponsor Workspace and select the **Tax Year** and **Offering**.
2. Drop a batch of Schedule K-1 (or Form 1099 / Form 1065) PDFs into the uploader.
3. **Browser-Side Hint Extraction**:
   - Your browser runs an isolated `pdfjs-dist` Web Worker (`isEvalSupported: false`) to inspect filenames and first-page text for entity names and **last-4 TIN digits** only.
   - Filenames are automatically sanitized so full 9-digit SSNs/EINs in raw filenames are stripped before anything is sent to the server.
   - The Cloudflare Worker **never parses PDFs**, eliminating server-side PDF parser RCE and memory-exhaustion risks.
4. **Mandatory Human Confirmation**:
   - Review the suggested Investor Profile match for each file, adjust any uncertain matches manually, and explicitly check the confirmation toggle before uploading.
   - Each confirmed PDF is encrypted with `CREE` v1 AES-256-GCM into private R2 and bound to the target `profile_id` with a cryptographic metadata MAC (`m1.k{N}:`).

## K-1 Ready Notifications

Once K-1s are uploaded for an offering and tax year, trigger **Send K-1 Ready Notices**:

- Investors receive a concise notification via `EMAIL_QUEUE` informing them that their tax document is ready in the portal.
- **No K-1 PDFs, dollar figures, or TINs are ever included in the email.**

## Step-Up Downloads & Audit Trail

- Whenever an Investor, Co-Signer, CPA, or Sponsor Admin downloads a tax document (`tax_k1`, `tax_1099`, `tax_other`), CREInvestor requires **recent step-up MFA** (Passkey/TOTP if enrolled, otherwise Email OTP).
- Every download verifies the document's `meta_mac`, streams decrypted chunks directly from private R2 through the Worker, and appends an HMAC-chained `doc.download` entry to `AuditSequencer`.

## Scoped CPA Access (`cpa_tax_only`)

Investors or Sponsor Admins can share an Investor Profile with an external CPA using the **`cpa_tax_only`** role:

- CPAs see **only** tax documents (`tax_k1`, `tax_1099`, `tax_other`), FMV letters, and tax requests for the exact profiles shared with them.
- CPAs cannot view CRM notes, non-tax offering reports, deal rooms, bank accounts, or other profiles.
- Access can be revoked instantaneously by either the investor or a sponsor admin.

## Historical Fair Market Value (FMV) Letters & Tax Requests

- **FMV Letters**: Investors (especially SDIRA custodians) and CPAs can generate printable historical **Fair Market Value Letters** as of any calendar date, computed strictly from active/redeemed holdings and posted ledger balances up to that date.
- **Tax Requests**: Investors and CPAs can submit missing-K-1 or amended-return requests directly to the sponsor team and track resolution status.
