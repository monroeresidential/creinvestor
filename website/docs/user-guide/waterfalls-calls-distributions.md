---
id: waterfalls-calls-distributions
title: Waterfalls, Capital Calls & Distributions
sidebar_position: 8
---

# Waterfalls, Capital Calls & Fraud-Controlled Distributions

CREInvestor includes a native **integer-cent waterfall engine**, **commitment-weighted capital calls**, and **fraud-controlled distribution batches** connected directly to your ledger and bank-account controls.

## Multi-Tier Waterfall Engine

Open **Waterfalls & Ops** in the Sponsor Workspace to configure and run offering waterfalls.

### 1. Save Versioned Waterfall Models

Waterfall models are **immutable and versioned** (`v1`, `v2`, ...) with an `effective_from` date so mid-fund partnership amendments never rewrite historical distributions:

- **Modes**:
  - **European (Whole-Fund)**: Pooled across all holdings in the offering — GP promote is reached only after all LP capital/pref tiers are satisfied across the fund.
  - **American (Per-Holding Tranche)**: Evaluates tiers per holding tranche so matured tranches can reach promote independently.
- **Day-Count & Compounding**: `actual_365` or `30_360`; `simple`, `annual`, or `quarterly` chronological capital-account compounding.
- **Supported Tiers**:
  - `preferred_return` (whole-offering or class-specific priority, e.g., Class A before Class B; mid-fund rate changes accrue **piecewise** without retroactive inflation)
  - `return_of_capital` (whole-offering or class-specific)
  - `gp_catch_up` (configurable catch-up share and target GP share, tracking cumulative GP promote from earlier executed distributions)
  - `split_hurdle` (IRR hurdle bps and/or Equity Multiple / CoC hurdle bps)
  - `residual_split` (LP/GP split with optional multi-partner **Co-GP / JV splits** summing to 10,000 bps)

### 2. Calculate, Finalize & Export Runs

1. Select an offering, `asOfDate`, distributable cash amount, and either **Auto (Latest Effective Model for As-Of Date)** or a specific model version to create a **Draft Run**.
2. Inspect tier summaries and exact penny-conserving allocations (`sum(LP) + sum(GP) === distributableCents`).
3. Click **Finalize** (`sponsor_admin` + step-up MFA) to lock the run permanently (enforced both in application code and by SQLite database triggers).
4. Click **CPA CSV** on any draft or finalized run to download a formula-safe allocation breakdown for your fund administrator or CPA.

## Commitment-Type Capital Calls

1. Click **Issue Call** for an offering (or specific share class) with title, call date, due date, and total call amount.
2. CREInvestor calculates each holding's exact **remaining callable commitment** (`committed - grossContributed - openCalledUnfunded`), ensuring neither overlapping open calls nor returned capital (ROC) can ever cause a holding to exceed its total commitment.
3. As wires arrive, record partial or full funding against each item (`POST /api/capital-calls/:id/items/:itemId/fund`). Funding atomically posts a ledger `contribution` transaction, increments `holdings.funded_cents`, and transitions the call from `issued` → `partially_funded` → `funded`.

## Fraud-Controlled Distribution Batches

1. From any **finalized** waterfall run (or pro-rata across funded active holdings), click **Create Batch** to generate a draft distribution batch (each finalized waterfall run can produce at most one batch).
2. Click **Execute Batch** (`sponsor_admin` + step-up MFA):
   - Every recipient profile is evaluated **live inside the atomic database transaction** against Commit 7 payout controls:
     - **ACH**: Must have an active, sponsor-verified bank account whose cooling-off window has expired.
     - **Check**: Mailing address cooling-off window must have expired.
     - **Reinvest**: Eligible immediately (no external payout).
   - **Eligible items** transition to `released` and atomically post ledger transactions — splitting Return of Capital (`tx_type = 'return_of_capital'`, reducing `holdings.funded_cents`) from profit/pref (`tx_type = 'distribution'`).
   - **Ineligible items** are placed in **`held_fraud_control`** with an explicit `hold_reason` and **zero** posted ledger transactions.
3. Once a held investor's bank account is verified (by an independent admin under dual control) and their cooling-off window expires, click **Release Hold** on that individual item. Attempting to release early returns `409 PAYOUT_FRAUD_HOLD`.
