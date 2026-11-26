---
id: updates-and-documents
title: Investor Updates & Document Vault
sidebar_position: 4
---

# Investor Updates & Encrypted Document Vault

Keep investors informed with reliable, audited communications and encrypted document storage — without leaking sensitive files into email attachments or public storage URLs.

## Investor Updates Composer

1. Open **Updates** in the Sponsor Workspace and create a draft update targeted to:
   - **All Active Investors**,
   - **Offering Holders** (investors holding an active position in a specific offering), or
   - **Specific Tag** (e.g., VIP prospects or advisory board members).
2. Write your update using formatted HTML/rich text. CREInvestor sanitizes all update HTML with a strict allowlist (stripping scripts, event handlers, and unsafe URLs) before storing and rendering.
3. Click **Publish** to fan out recipient records to **`EMAIL_QUEUE`**.

### Reliable Email Delivery & Preference Center

- **Cloudflare Email Service + Queues**: Bulk updates are processed asynchronously with automatic retries on transient errors and dead-letter queueing (`EMAIL_DLQ`) plus hourly maintenance retries.
- **One-Click Unsubscribe (RFC 8058)**: Every marketing/update email includes `List-Unsubscribe` and `List-Unsubscribe-Post` headers plus a link to the **Preference Center** (`/preferences#token=...`), where recipients can opt out of marketing updates without losing access to mandatory security or K-1 ready alerts.
- **Zero Financial Attachments**: Update emails never attach PDFs or sensitive tax files; investors sign into their portal to preview or download encrypted documents.

## Encrypted General Document Vault

All files uploaded to CREInvestor are encrypted in the Worker with chunked **AES-256-GCM (`CREE` v1)** using a unique per-document 256-bit Data Encryption Key (DEK) before being written to your private R2 bucket.

- Upload **General Documents** (`offering`, `quarterly_report`, `subscription`, `operating_agreement`, `other`) scoped to an Offering or a specific Investor Profile.
- **In-Browser PDF Preview**: Investors and sponsor team members can preview PDFs directly in the browser using a pinned `pdfjs-dist` canvas viewer (`isEvalSupported: false`, no `'unsafe-eval'`) with watermarked/audited streaming downloads.
- **Soft Delete**: Deleting a document immediately hides it from all users and blocks downloads while preserving the underlying ciphertext object in R2 for compliance retention under R2 Bucket Lock.
