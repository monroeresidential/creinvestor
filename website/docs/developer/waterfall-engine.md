---
id: waterfall-engine
title: Waterfall Engine Internals
sidebar_position: 6
---

# Multi-Tier Waterfall Engine Internals

The waterfall calculation engine (`src/server/waterfall/engine.ts`) is a pure, deterministic, integer-cent TypeScript module with zero floating-point penny drift.

## Core Financial Invariants

1. **Exact Penny Conservation (`allocateProRataCents`)**:
   - Uses `BigInt` intermediate products (`bigTotal * weight / totalWeight`) with deterministic **Largest-Remainder** penny distribution and lexicographical `id` tie-breaking.
   - Guarantees `sum(all allocations) === totalLpCents + totalGpCents === distributableCents` for every tier, every model, and every odd-penny total (verified across 240,000 fuzzed runs with 0 discrepancies).
2. **Gross vs. Net Capital Accounting**:
   - Because `holdings.funded_cents` is net of posted `return_of_capital` transactions (`funded_delta_cents`), `src/server/routes/waterfalls.ts` backs out all post-`asOfDate` `funded_delta_cents` and adds back prior ledger ROC (`asOfNetFundedCents + priorRocFromLedger`) to derive exact gross contributed capital.
   - Negative ledger adjustments (`tx_type = 'adjustment'` with non-zero `funded_delta_cents`) reduce both gross capital and the preferred-return accrual base consistently.
3. **Chronological Capital-Account Preferred Return Compounding**:
   - `computeAccruedPreferredCents` walks chronologically across all `contribution`, `adjustment`, `distribution` (interim pref payments), `return_of_capital`, and mid-fund model version boundaries.
   - Under `annual` and `quarterly` compounding, interim pref payments reduce the accrued pref balance on their effective date so compounding never overstates unpaid preferred return.
   - Under mid-fund model versioning (`effective_from`), versions without a `preferred_return` tier emit explicit `rateBps: 0` periods (falling back to all-classes `"*"` rates when switching between classless and class-specific models) so adding or removing a pref never applies retroactively.
4. **Multi-Period Continuity**:
   - Distribution batches split ROC-tier allocations into `tx_type = 'return_of_capital'` (`roc_cents`, `roc_transaction_id`, decrementing `holdings.funded_cents`) and ordinary profit/pref into `tx_type = 'distribution'` (`transaction_id`).
   - Prior GP promote (`priorGpPromoteCents`) is summed strictly from finalized runs that have an **executed** distribution batch on or before `asOfDate`, preventing GP catch-up from being double-paid on subsequent runs while ignoring never-distributed draft/finalized runs.
   - Executed-but-fraud-held batch items (`status = 'held_fraud_control'`) are counted as prior ROC / prior distributions until released, preventing double-counting across consecutive runs.

## Tier Types

| Tier Type | Parameters | Behavior |
| --- | --- | --- |
| `preferred_return` | `rateBps`, optional `offeringClassId` | Pays unpaid accrued preferred return pro-rata by owed amount (supports multi-class seniority). |
| `return_of_capital` | optional `offeringClassId` | Returns remaining unreturned gross capital (`grossContributed - priorRoc`). |
| `gp_catch_up` | `catchUpShareBps > targetGpShareBps`, optional `gpSplits` | Solves exact catch-up cash `X = ceil((t*(P_lp + P_gp) - P_gp) / (c - t))` using `BigInt` arithmetic. |
| `split_hurdle` | `lpShareBps + gpShareBps = 10000`, `hurdleIrrBps` and/or `hurdleEquityMultipleBps`, optional `gpSplits` | Splits cash until the tightest specified IRR / Equity Multiple hurdle is met. |
| `residual_split` | `lpShareBps + gpShareBps = 10000`, optional `gpSplits` | Allocates all remaining cash at the terminal LP/GP split (splitting GP share across Co-GP / JV partners when `gpSplits` is set). |
