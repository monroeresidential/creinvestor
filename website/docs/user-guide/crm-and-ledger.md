---
id: crm-and-ledger
title: Investor CRM & Core Ledger
sidebar_position: 3
---

# Investor CRM & Core Ledger

The **Sponsor Workspace** gives your investor relations and asset management team a unified view of contacts, investing entities, fundraising pipelines, offerings, and capital ledgers.

## Contacts & Tags

- Create, filter, and search **Contacts** by status (`lead`, `prospect`, `active_investor`, `past_investor`, `inactive`), owner, lead source, UTM attribution, or tag.
- **Bulk CSV Import & Export**:
  - Import contacts idempotently via CSV (duplicate emails are skipped without clobbering existing records).
  - Export filtered contact lists as **formula-injection-safe CSVs** (cells beginning with `=`, `+`, `-`, `@`, tab, or CR are neutralized with a leading apostrophe). Full TINs are **never** included in exports.
- **Invite to Portal**: Click **Invite** on any contact to email a single-use, 72-hour hashed onboarding link (`#token=...`) so the investor can create their portal login safely.

## Multi-Entity Investor Profiles & Encrypted TINs

A single human contact frequently invests through multiple legal entities (e.g., an Individual account, a Family Trust, an LLC, and a Self-Directed IRA).

- Attach any number of **Investor Profiles** to a contact, each with its own `entityType`, `legalName`, mailing address, and distribution preference (`ach`, `check`, or `reinvest`).
- **Profile Sharing**: Grant `co_signer`, `read_only`, or `cpa_tax_only` access to another user on a specific profile without exposing unrelated profiles.
- **Encrypted TIN / SSN / EIN Handling**:
  - Only a step-up-verified **`sponsor_admin`** can set or reveal a profile's full TIN (`PUT /api/crm/profiles/:id/tax-id` and `POST /api/crm/profiles/:id/reveal-tax-id`).
  - Only the masked **last 4 digits** are displayed in standard lists; full TINs are encrypted at rest with per-row AES-256-GCM and every reveal writes a tamper-evident audit entry.
- **Payout Address Cooling-Off**: Updating a profile's mailing address or distribution preference requires step-up authentication, triggers immediate security alerts to both the investor and all sponsor admins, and places mailed check payouts into a mandatory cooling-off hold.

## Accreditations, Pipelines, Tasks & Activities

- **Accreditations**: Record 506(c) verification method, verifier name, status (`pending`, `verified`, `expired`, `rejected`), and expiration date.
- **Fundraising Pipelines**: Organize prospects into custom ordered stages (`New Lead` → `Call Scheduled` → `Deal Room Invited` → `Soft Committed` → `Funded`) with target commitment amounts.
- **Tasks & Activity Timeline**: Assign follow-up tasks with due dates and log calls, meetings, notes, and inbound investor replies on the contact timeline.

## Offerings, Holdings & Transactions Ledger

- **Offerings & Classes**: Create deals with asset type, location, Reg D rule (`506b` or `506c`), target raise, minimum investment, and optional share classes (e.g., Class A Preferred, Class B Common) for multi-class waterfalls and capital calls.
- **Holdings**: Link an Investor Profile to an Offering with `committedCents`, `ownershipBps`, `units`, and status (`committed`, `active`, `redeemed`, `transferred`).
- **Ledger Integrity**:
  - `holdings.funded_cents` is **never** edited directly; it is only updated atomically through posted `contribution`, `return_of_capital`, or `adjustment` transactions (`applyToFunded`).
  - Transactions can be created as `pending` and later posted, or posted immediately; a `sponsor_admin` can single-use void a posted transaction, which atomically reverses its `funded_delta_cents`.
  - Bulk CSV transaction imports and formula-safe ledger exports are built in.
