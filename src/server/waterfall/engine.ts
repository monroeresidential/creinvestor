/**
 * Pure Multi-Tier Commercial Real Estate Waterfall Engine (Commit 9).
 *
 * Financial invariants:
 * - Strictly integer-cent arithmetic (`bigint` intermediate scaling) — NEVER loses or invents pennies.
 * - Deterministic Largest-Remainder allocation (`allocateProRataCents`) guarantees exact conservation:
 *   `sum(all allocations) === distributableCents` for EVERY tier and EVERY total!
 * - Supports:
 *   1. Preferred Return (simple, annual compounding, quarterly compounding; Actual/365 & 30/360 day-count),
 *   2. Multi-class priority (optional `offeringClassId` on pref & ROC tiers),
 *   3. Return of Capital (ROC),
 *   4. GP Catch-Up (`catchUpShareBps` up to `targetGpShareBps` of profit above ROC),
 *   5. IRR & Equity Multiple (CoC) Split Hurdles,
 *   6. Residual Splits & Co-GP / JV Splits (`gpSplits` summing to 10,000 bps),
 *   7. European (whole-fund) & American (deal-by-deal) waterfall modes.
 */

export type WaterfallMode = "european" | "american";
export type DayCountConvention = "actual_365" | "30_360";
export type CompoundingMode = "simple" | "annual" | "quarterly";

export interface GpSplitPartner {
  label: string;
  shareBps: number; // 1..10000; sum across partners must equal 10000
}

export type WaterfallTier =
  | {
      type: "preferred_return";
      rateBps: number; // e.g., 800 = 8.00%
      offeringClassId?: string | null;
      label?: string;
    }
  | {
      type: "return_of_capital";
      offeringClassId?: string | null;
      label?: string;
    }
  | {
      type: "gp_catch_up";
      catchUpShareBps: number; // e.g., 10000 = 100% GP catch-up, 5000 = 50/50 catch-up
      targetGpShareBps: number; // e.g., 2000 = 20% of cumulative profit above ROC
      gpSplits?: GpSplitPartner[];
      label?: string;
    }
  | {
      type: "split_hurdle";
      lpShareBps: number;
      gpShareBps: number;
      hurdleIrrBps?: number | null; // e.g., 1500 = 15.00% IRR
      hurdleEquityMultipleBps?: number | null; // e.g., 15000 = 1.50x CoC multiple
      gpSplits?: GpSplitPartner[];
      label?: string;
    }
  | {
      type: "residual_split";
      lpShareBps: number;
      gpShareBps: number;
      gpSplits?: GpSplitPartner[];
      label?: string;
    };

export interface WaterfallCashflowEvent {
  date: string; // YYYY-MM-DD
  /** Negative for LP contributions (cash out), positive for LP distributions/ROC (cash in). */
  amountCents: number;
  txType: "contribution" | "distribution" | "return_of_capital" | "fee" | "adjustment";
}

export interface WaterfallHoldingInput {
  holdingId: string;
  profileId: string;
  recipientLabel: string;
  offeringClassId: string | null;
  committedCents: number;
  /** Gross cumulative contributed capital as of `asOfDate` (BEFORE subtracting prior ROC). */
  fundedCents: number;
  priorDistributionsCents: number;
  priorRocCents: number;
  /** Prior GP promote already allocated for this holding's tranche (used in American per-holding mode). */
  priorGpPromoteCents?: number;
  cashflows: WaterfallCashflowEvent[];
}

export interface PrefRatePeriod {
  effectiveFrom: string; // YYYY-MM-DD
  rateBps: number;
  compounding: CompoundingMode;
  dayCount: DayCountConvention;
}

export interface WaterfallModelConfig {
  mode: WaterfallMode;
  dayCount: DayCountConvention;
  compounding: CompoundingMode;
  tiers: WaterfallTier[];
}

export interface WaterfallAllocationLine {
  holdingId: string | null;
  profileId: string | null;
  recipientRole: "lp" | "gp" | "co_gp";
  recipientLabel: string;
  tierIndex: number;
  tierType: WaterfallTier["type"];
  amountCents: number;
}

export interface WaterfallTierSummary {
  tierIndex: number;
  tierType: WaterfallTier["type"];
  label: string;
  allocatedCents: number;
  lpCents: number;
  gpCents: number;
}

export interface WaterfallResult {
  distributableCents: number;
  totalLpCents: number;
  totalGpCents: number;
  allocations: WaterfallAllocationLine[];
  tierSummaries: WaterfallTierSummary[];
}

/**
 * Exact integer-cent pro-rata allocator using `bigint` floors + deterministic Largest-Remainder method.
 * Tie-breaks deterministically by lexicographical `id` so repeated runs produce identical penny assignments.
 */
export function allocateProRataCents(
  totalCents: number,
  entries: Array<{ id: string; weight: number }>
): Map<string, number> {
  const result = new Map<string, number>();
  if (totalCents <= 0 || entries.length === 0) {
    for (const e of entries) result.set(e.id, 0);
    return result;
  }

  const positive = entries.filter((e) => e.weight > 0);
  if (positive.length === 0) {
    for (const e of entries) result.set(e.id, 0);
    return result;
  }

  const totalWeight = positive.reduce((acc, e) => acc + BigInt(e.weight), 0n);
  const bigTotal = BigInt(totalCents);

  const items = positive.map((e) => {
    const num = bigTotal * BigInt(e.weight);
    const floor = num / totalWeight;
    const rem = num % totalWeight;
    return { id: e.id, floor: Number(floor), rem };
  });

  let assigned = items.reduce((sum, it) => sum + it.floor, 0);
  let penniesLeft = totalCents - assigned;

  // Deterministic Largest-Remainder ordering
  const ranked = [...items].sort((a, b) => {
    if (a.rem !== b.rem) return a.rem > b.rem ? -1 : 1;
    return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
  });

  for (let i = 0; i < ranked.length && penniesLeft > 0; i++) {
    ranked[i]!.floor += 1;
    penniesLeft -= 1;
    assigned += 1;
  }

  for (const e of entries) result.set(e.id, 0);
  for (const it of ranked) result.set(it.id, it.floor);
  return result;
}

function parseYmd(ymd: string): { y: number; m: number; d: number; utcMs: number } {
  const [yStr, mStr, dStr] = ymd.split("-");
  const y = Number(yStr);
  const m = Number(mStr);
  const d = Number(dStr);
  return { y, m, d, utcMs: Date.UTC(y, m - 1, d) };
}

/**
 * Exact year-fraction between two ISO YYYY-MM-DD calendar dates under Actual/365 or US 30/360.
 */
export function computeYearFraction(
  startYmd: string,
  endYmd: string,
  convention: DayCountConvention
): number {
  const s = parseYmd(startYmd);
  const e = parseYmd(endYmd);
  if (e.utcMs <= s.utcMs) return 0;

  if (convention === "30_360") {
    const d1 = Math.min(s.d, 30);
    const d2 = d1 === 30 ? Math.min(e.d, 30) : e.d;
    const days360 = (e.y - s.y) * 360 + (e.m - s.m) * 30 + (d2 - d1);
    return Math.max(0, days360) / 360;
  }

  const actualDays = Math.round((e.utcMs - s.utcMs) / 86_400_000);
  return Math.max(0, actualDays) / 365;
}

/**
 * Computes accrued unpaid preferred return in exact integer cents as of `asOfDate`
 * using chronological capital-account stepping across contribution, ROC, and interim distribution
 * events under `simple`, `annual`, or `quarterly` compounding.
 * Supports piecewise rate schedules across mid-fund model versions via optional `rateSchedule` (S4).
 */
export function computeAccruedPreferredCents(options: {
  holding: WaterfallHoldingInput;
  rateBps: number;
  asOfDate: string;
  dayCount: DayCountConvention;
  compounding: CompoundingMode;
  priorPrefPaidCents: number;
  rateSchedule?: PrefRatePeriod[];
}): number {
  const schedule: PrefRatePeriod[] =
    options.rateSchedule && options.rateSchedule.length > 0
      ? [...options.rateSchedule].sort((a, b) =>
          a.effectiveFrom < b.effectiveFrom ? -1 : a.effectiveFrom > b.effectiveFrom ? 1 : 0
        )
      : [
          {
            effectiveFrom: "0000-01-01",
            rateBps: options.rateBps,
            compounding: options.compounding,
            dayCount: options.dayCount,
          },
        ];

  const events = [...options.holding.cashflows]
    .filter(
      (cf) =>
        cf.date <= options.asOfDate &&
        (cf.txType === "contribution" ||
          cf.txType === "return_of_capital" ||
          cf.txType === "distribution" ||
          (cf.txType === "adjustment" && cf.amountCents !== 0))
    )
    .sort((a, b) => (a.date < b.date ? -1 : a.date > b.date ? 1 : 0));

  // No dated cashflows -> 0 accrued preferred return (never fabricate synthetic 1-year accrual).
  if (events.length === 0) {
    return 0;
  }

  const firstDate = events[0]!.date;
  const eventsByDate = new Map<string, WaterfallCashflowEvent[]>();
  const dateSet = new Set<string>([options.asOfDate]);
  for (const ev of events) {
    dateSet.add(ev.date);
    const list = eventsByDate.get(ev.date) ?? [];
    list.push(ev);
    eventsByDate.set(ev.date, list);
  }
  for (const seg of schedule) {
    if (seg.effectiveFrom > firstDate && seg.effectiveFrom < options.asOfDate) {
      dateSet.add(seg.effectiveFrom);
    }
  }
  const timeline = [...dateSet].sort();

  const resolveActiveSegment = (date: string): PrefRatePeriod | null => {
    let active: PrefRatePeriod | null = null;
    for (const seg of schedule) {
      if (seg.effectiveFrom <= date) active = seg;
      else break;
    }
    return active;
  };

  let unreturnedPrincipal = 0;
  let accruedPref = 0;
  let datedPrefPaymentsApplied = 0;

  for (let i = 0; i < timeline.length; i++) {
    const curDate = timeline[i]!;
    if (i > 0) {
      const prevDate = timeline[i - 1]!;
      const seg = resolveActiveSegment(prevDate);
      if (seg && seg.rateBps > 0 && unreturnedPrincipal > 0) {
        const yf = computeYearFraction(prevDate, curDate, seg.dayCount);
        if (yf > 0) {
          const r = seg.rateBps / 10_000;
          if (seg.compounding === "simple") {
            accruedPref += unreturnedPrincipal * r * yf;
          } else if (seg.compounding === "annual") {
            accruedPref += (unreturnedPrincipal + accruedPref) * (Math.pow(1 + r, yf) - 1);
          } else {
            accruedPref += (unreturnedPrincipal + accruedPref) * (Math.pow(1 + r / 4, 4 * yf) - 1);
          }
        }
      }
    }

    // Apply all cashflows on `curDate`: contributions & capital adjustments first, then interim distributions (paying accrued pref), then ROC.
    const dayEvents = eventsByDate.get(curDate);
    if (dayEvents) {
      for (const ev of dayEvents) {
        if (ev.txType === "contribution") {
          unreturnedPrincipal += Math.abs(ev.amountCents);
        } else if (ev.txType === "adjustment") {
          // Signed cashflow convention: negative = capital added, positive = capital reduced
          unreturnedPrincipal = Math.max(0, unreturnedPrincipal - ev.amountCents);
        }
      }
      for (const ev of dayEvents) {
        if (ev.txType === "distribution") {
          const pay = Math.abs(ev.amountCents);
          datedPrefPaymentsApplied += pay;
          accruedPref = Math.max(0, accruedPref - pay);
        }
      }
      for (const ev of dayEvents) {
        if (ev.txType === "return_of_capital") {
          unreturnedPrincipal = Math.max(0, unreturnedPrincipal - Math.abs(ev.amountCents));
        }
      }
    }
  }

  // Apply any additional pref payments not represented by dated distribution cashflows
  // (e.g. an earlier preferred_return tier within this same run, or direct unit-test inputs).
  const extraPrefOffset = Math.max(0, options.priorPrefPaidCents - datedPrefPaymentsApplied);
  return Math.max(0, Math.round(accruedPref) - extraPrefOffset);
}

/**
 * Computes exact terminal LP cashflow (in integer cents) required at `asOfDate` so that
 * the LP cashflow series achieves the target annualized IRR (`targetIrrBps`, e.g. 1500 = 15.00%).
 * Returns 0 if the target IRR is already met or exceeded by prior cashflows.
 */
export function computeRequiredLpCashForIrrBps(options: {
  cashflows: Array<{ date: string; amountCents: number }>;
  asOfDate: string;
  targetIrrBps: number;
  dayCount: DayCountConvention;
  alreadyDistributedTodayCents: number;
}): number {
  const r = options.targetIrrBps / 10_000;
  // Terminal value (future value at asOfDate) of all prior cashflows at discount/compound rate r:
  // Sum(cf_i * (1 + r)^yf_i) + alreadyDistributedToday + X = 0  =>  X = -Sum(cf_i * (1 + r)^yf_i) - alreadyDistributedToday
  let fvCents = 0;
  for (const cf of options.cashflows) {
    if (cf.date > options.asOfDate) continue;
    const yf = computeYearFraction(cf.date, options.asOfDate, options.dayCount);
    fvCents += cf.amountCents * Math.pow(1 + r, yf);
  }
  const required = Math.ceil(-fvCents) - options.alreadyDistributedTodayCents;
  return Math.max(0, required);
}

function splitBpsExact(
  totalCents: number,
  firstBps: number,
  secondBps: number
): [number, number] {
  const map = allocateProRataCents(totalCents, [
    { id: "a", weight: firstBps },
    { id: "b", weight: secondBps },
  ]);
  return [map.get("a") ?? 0, map.get("b") ?? 0];
}

function buildHoldingWeights(holdings: WaterfallHoldingInput[]): Array<{ id: string; weight: number }> {
  const primary = holdings.map((h) => ({
    id: h.holdingId,
    weight: h.fundedCents > 0 ? h.fundedCents : h.committedCents,
  }));
  if (primary.some((w) => w.weight > 0)) {
    return primary;
  }
  return holdings.map((h) => ({ id: h.holdingId, weight: 1 }));
}

function appendGpSplitAllocations(options: {
  gpCents: number;
  gpSplits?: GpSplitPartner[];
  tierIndex: number;
  tierType: WaterfallTier["type"];
  allocations: WaterfallAllocationLine[];
  holdingId?: string | null;
}): void {
  if (options.gpCents <= 0) return;
  const splits =
    options.gpSplits && options.gpSplits.length > 0
      ? options.gpSplits
      : [{ label: "General Partner (Promote)", shareBps: 10_000 }];

  const map = allocateProRataCents(
    options.gpCents,
    splits.map((s, idx) => ({ id: `${idx}:${s.label}`, weight: s.shareBps }))
  );

  splits.forEach((s, idx) => {
    const amt = map.get(`${idx}:${s.label}`) ?? 0;
    if (amt <= 0) return;
    options.allocations.push({
      holdingId: options.holdingId ?? null,
      profileId: null,
      recipientRole: splits.length > 1 && idx > 0 ? "co_gp" : "gp",
      recipientLabel: s.label,
      tierIndex: options.tierIndex,
      tierType: options.tierType,
      amountCents: amt,
    });
  });
}

function runSinglePoolWaterfall(options: {
  distributableCents: number;
  asOfDate: string;
  model: WaterfallModelConfig;
  holdings: WaterfallHoldingInput[];
  priorGpPromoteCents?: number;
  prefRateSchedulesByClass?: Map<string, PrefRatePeriod[]>;
  gpHoldingId?: string | null;
}): WaterfallResult {
  const allocations: WaterfallAllocationLine[] = [];
  const tierSummaries: WaterfallTierSummary[] = [];
  let remaining = options.distributableCents;
  const priorGpPromote = Math.max(0, options.priorGpPromoteCents ?? 0);

  // Per-holding live tracking across tiers within this run
  const holdingState = new Map(
    options.holdings.map((h) => [
      h.holdingId,
      {
        holding: h,
        unreturnedCapitalCents: Math.max(0, h.fundedCents - h.priorRocCents),
        priorNonRocDistCents: Math.max(0, h.priorDistributionsCents - h.priorRocCents),
        runRocCents: 0,
        runProfitCents: 0,
        runTotalLpCents: 0,
      },
    ])
  );

  let runTotalLpCents = 0;
  let runTotalGpCents = 0;
  let runTotalLpProfitCents = 0;

  // Compute aggregate historical LP profit & total contributions for whole-pool hurdles
  const totalContributedCents = options.holdings.reduce((s, h) => s + Math.max(0, h.fundedCents), 0);
  const totalPriorLpCashCents = options.holdings.reduce((s, h) => s + Math.max(0, h.priorDistributionsCents), 0);
  const allLpCashflows = options.holdings.flatMap((h) =>
    h.cashflows
      .filter((cf) => cf.date <= options.asOfDate)
      .map((cf) => ({ date: cf.date, amountCents: cf.amountCents }))
  );

  for (let tierIndex = 0; tierIndex < options.model.tiers.length; tierIndex++) {
    const tier = options.model.tiers[tierIndex]!;
    let tierLp = 0;
    let tierGp = 0;

    if (remaining <= 0) {
      tierSummaries.push({
        tierIndex,
        tierType: tier.type,
        label: tier.label ?? tier.type,
        allocatedCents: 0,
        lpCents: 0,
        gpCents: 0,
      });
      continue;
    }

    if (tier.type === "preferred_return") {
      const eligible = [...holdingState.values()].filter(
        (st) => !tier.offeringClassId || st.holding.offeringClassId === tier.offeringClassId
      );
      const owedEntries: Array<{ id: string; weight: number }> = [];
      let totalOwed = 0;
      for (const st of eligible) {
        const scheduleKey = tier.offeringClassId ?? st.holding.offeringClassId ?? "*";
        const rateSchedule =
          options.prefRateSchedulesByClass?.get(scheduleKey) ??
          options.prefRateSchedulesByClass?.get("*");
        const owed = computeAccruedPreferredCents({
          holding: st.holding,
          rateBps: tier.rateBps,
          asOfDate: options.asOfDate,
          dayCount: options.model.dayCount,
          compounding: options.model.compounding,
          priorPrefPaidCents: st.priorNonRocDistCents + st.runProfitCents,
          rateSchedule,
        });
        if (owed > 0) {
          owedEntries.push({ id: st.holding.holdingId, weight: owed });
          totalOwed += owed;
        }
      }

      const toDistribute = Math.min(remaining, totalOwed);
      if (toDistribute > 0) {
        const split = allocateProRataCents(toDistribute, owedEntries);
        for (const [hid, amt] of split.entries()) {
          if (amt <= 0) continue;
          const st = holdingState.get(hid)!;
          st.runProfitCents += amt;
          st.runTotalLpCents += amt;
          allocations.push({
            holdingId: hid,
            profileId: st.holding.profileId,
            recipientRole: "lp",
            recipientLabel: st.holding.recipientLabel,
            tierIndex,
            tierType: tier.type,
            amountCents: amt,
          });
        }
        tierLp = toDistribute;
        runTotalLpCents += toDistribute;
        runTotalLpProfitCents += toDistribute;
        remaining -= toDistribute;
      }
    } else if (tier.type === "return_of_capital") {
      const eligible = [...holdingState.values()].filter(
        (st) => !tier.offeringClassId || st.holding.offeringClassId === tier.offeringClassId
      );
      const unreturnedEntries = eligible
        .filter((st) => st.unreturnedCapitalCents > 0)
        .map((st) => ({ id: st.holding.holdingId, weight: st.unreturnedCapitalCents }));
      const totalUnreturned = unreturnedEntries.reduce((s, e) => s + e.weight, 0);
      const toDistribute = Math.min(remaining, totalUnreturned);

      if (toDistribute > 0) {
        const split = allocateProRataCents(toDistribute, unreturnedEntries);
        for (const [hid, amt] of split.entries()) {
          if (amt <= 0) continue;
          const st = holdingState.get(hid)!;
          st.unreturnedCapitalCents = Math.max(0, st.unreturnedCapitalCents - amt);
          st.runRocCents += amt;
          st.runTotalLpCents += amt;
          allocations.push({
            holdingId: hid,
            profileId: st.holding.profileId,
            recipientRole: "lp",
            recipientLabel: st.holding.recipientLabel,
            tierIndex,
            tierType: tier.type,
            amountCents: amt,
          });
        }
        tierLp = toDistribute;
        runTotalLpCents += toDistribute;
        remaining -= toDistribute;
      }
    } else if (tier.type === "gp_catch_up") {
      // Solve exact cash needed for GP to catch up to `targetGpShareBps` of profit above ROC:
      // Let P_lp = cumulative LP profit so far, P_gp = cumulative GP promote so far,
      // c = catchUpShareBps / 10000, t = targetGpShareBps / 10000.
      // After distributing X in catch-up: (P_gp + c*X) = t * (P_lp + P_gp + X)
      // => X * (c - t) = t * (P_lp + P_gp) - P_gp
      const cBps = BigInt(tier.catchUpShareBps);
      const tBps = BigInt(tier.targetGpShareBps);
      const cumLpProfit = BigInt(
        runTotalLpProfitCents +
          [...holdingState.values()].reduce((s, st) => s + st.priorNonRocDistCents, 0)
      );
      const cumGpProfit = BigInt(priorGpPromote + runTotalGpCents);

      if (cBps > tBps) {
        const numerator = tBps * (cumLpProfit + cumGpProfit) - 10_000n * cumGpProfit;
        const denom = cBps - tBps;
        const neededBig = numerator > 0n ? (numerator + denom - 1n) / denom : 0n;
        const toDistribute = Math.min(remaining, Number(neededBig));

        if (toDistribute > 0) {
          const [gpAmt, lpAmt] = splitBpsExact(
            toDistribute,
            tier.catchUpShareBps,
            10_000 - tier.catchUpShareBps
          );
          if (gpAmt > 0) {
            appendGpSplitAllocations({
              gpCents: gpAmt,
              gpSplits: tier.gpSplits,
              tierIndex,
              tierType: tier.type,
              allocations,
              holdingId: options.gpHoldingId ?? null,
            });
            tierGp = gpAmt;
            runTotalGpCents += gpAmt;
          }
          if (lpAmt > 0) {
            const weights = buildHoldingWeights(options.holdings);
            const lpSplit = allocateProRataCents(lpAmt, weights);
            for (const [hid, amt] of lpSplit.entries()) {
              if (amt <= 0) continue;
              const st = holdingState.get(hid)!;
              st.runProfitCents += amt;
              st.runTotalLpCents += amt;
              allocations.push({
                holdingId: hid,
                profileId: st.holding.profileId,
                recipientRole: "lp",
                recipientLabel: st.holding.recipientLabel,
                tierIndex,
                tierType: tier.type,
                amountCents: amt,
              });
            }
            tierLp = lpAmt;
            runTotalLpCents += lpAmt;
            runTotalLpProfitCents += lpAmt;
          }
          remaining -= toDistribute;
        }
      }
    } else if (tier.type === "split_hurdle") {
      // Determine maximum LP cash needed to hit the hurdle (IRR or Equity Multiple / CoC)
      let requiredLpCents = remaining; // default if neither hurdle set
      const caps: number[] = [];

      if (tier.hurdleEquityMultipleBps && tier.hurdleEquityMultipleBps > 0 && totalContributedCents > 0) {
        const targetTotalLpCash = Number(
          (BigInt(totalContributedCents) * BigInt(tier.hurdleEquityMultipleBps) + 9_999n) / 10_000n
        );
        caps.push(Math.max(0, targetTotalLpCash - (totalPriorLpCashCents + runTotalLpCents)));
      }
      if (tier.hurdleIrrBps && tier.hurdleIrrBps > 0 && allLpCashflows.length > 0) {
        caps.push(
          computeRequiredLpCashForIrrBps({
            cashflows: allLpCashflows,
            asOfDate: options.asOfDate,
            targetIrrBps: tier.hurdleIrrBps,
            dayCount: options.model.dayCount,
            alreadyDistributedTodayCents: runTotalLpCents,
          })
        );
      }

      if (caps.length > 0) {
        // Hurdle requires satisfying the tightest (max) target if both specified
        requiredLpCents = Math.max(...caps);
      }

      // Total tier cash needed so LP receives `requiredLpCents` at `lpShareBps`
      const totalNeededForTier =
        tier.lpShareBps > 0
          ? Number(
              (BigInt(requiredLpCents) * 10_000n + BigInt(tier.lpShareBps) - 1n) /
                BigInt(tier.lpShareBps)
            )
          : 0;
      const toDistribute = Math.min(remaining, Math.max(0, totalNeededForTier));

      if (toDistribute > 0) {
        const [lpAmt, gpAmt] = splitBpsExact(toDistribute, tier.lpShareBps, tier.gpShareBps);
        if (lpAmt > 0) {
          const weights = buildHoldingWeights(options.holdings);
          const lpSplit = allocateProRataCents(lpAmt, weights);
          for (const [hid, amt] of lpSplit.entries()) {
            if (amt <= 0) continue;
            const st = holdingState.get(hid)!;
            st.runProfitCents += amt;
            st.runTotalLpCents += amt;
            allocations.push({
              holdingId: hid,
              profileId: st.holding.profileId,
              recipientRole: "lp",
              recipientLabel: st.holding.recipientLabel,
              tierIndex,
              tierType: tier.type,
              amountCents: amt,
            });
          }
          tierLp = lpAmt;
          runTotalLpCents += lpAmt;
          runTotalLpProfitCents += lpAmt;
        }
        if (gpAmt > 0) {
          appendGpSplitAllocations({
            gpCents: gpAmt,
            gpSplits: tier.gpSplits,
            tierIndex,
            tierType: tier.type,
            allocations,
            holdingId: options.gpHoldingId ?? null,
          });
          tierGp = gpAmt;
          runTotalGpCents += gpAmt;
        }
        remaining -= toDistribute;
      }
    } else if (tier.type === "residual_split") {
      const toDistribute = remaining;
      if (toDistribute > 0) {
        const [lpAmt, gpAmt] = splitBpsExact(toDistribute, tier.lpShareBps, tier.gpShareBps);
        if (lpAmt > 0) {
          const weights = buildHoldingWeights(options.holdings);
          const lpSplit = allocateProRataCents(lpAmt, weights);
          for (const [hid, amt] of lpSplit.entries()) {
            if (amt <= 0) continue;
            const st = holdingState.get(hid)!;
            st.runProfitCents += amt;
            st.runTotalLpCents += amt;
            allocations.push({
              holdingId: hid,
              profileId: st.holding.profileId,
              recipientRole: "lp",
              recipientLabel: st.holding.recipientLabel,
              tierIndex,
              tierType: tier.type,
              amountCents: amt,
            });
          }
          tierLp = lpAmt;
          runTotalLpCents += lpAmt;
          runTotalLpProfitCents += lpAmt;
        }
        if (gpAmt > 0) {
          appendGpSplitAllocations({
            gpCents: gpAmt,
            gpSplits: tier.gpSplits,
            tierIndex,
            tierType: tier.type,
            allocations,
            holdingId: options.gpHoldingId ?? null,
          });
          tierGp = gpAmt;
          runTotalGpCents += gpAmt;
        }
        remaining -= toDistribute;
      }
    }

    tierSummaries.push({
      tierIndex,
      tierType: tier.type,
      label: tier.label ?? tier.type,
      allocatedCents: tierLp + tierGp,
      lpCents: tierLp,
      gpCents: tierGp,
    });
  }

  // Conservation safeguard: if model tiers had no residual_split and cash remains, allocate remaining 100% pro-rata to LPs!
  if (remaining > 0 && options.holdings.length > 0) {
    const weights = buildHoldingWeights(options.holdings);
    const remSplit = allocateProRataCents(remaining, weights);
    for (const [hid, amt] of remSplit.entries()) {
      if (amt <= 0) continue;
      const st = holdingState.get(hid)!;
      allocations.push({
        holdingId: hid,
        profileId: st.holding.profileId,
        recipientRole: "lp",
        recipientLabel: st.holding.recipientLabel,
        tierIndex: options.model.tiers.length,
        tierType: "residual_split",
        amountCents: amt,
      });
    }
    runTotalLpCents += remaining;
    tierSummaries.push({
      tierIndex: options.model.tiers.length,
      tierType: "residual_split",
      label: "Unallocated Residual (100% LP)",
      allocatedCents: remaining,
      lpCents: remaining,
      gpCents: 0,
    });
    remaining = 0;
  }

  return {
    distributableCents: options.distributableCents,
    totalLpCents: runTotalLpCents,
    totalGpCents: runTotalGpCents,
    allocations,
    tierSummaries,
  };
}

/**
 * Executes the multi-tier waterfall calculation in either:
 * - `european` (whole-fund pooled waterfall across all offering holdings), OR
 * - `american` (per-holding tranche / deal-by-deal waterfall: allocates distributable cash pro-rata across
 *   holdings and evaluates tiers independently per holding so matured tranches reach promote without waiting
 *   on unreturned tranches).
 */
export function runWaterfallCalculation(options: {
  distributableCents: number;
  asOfDate: string;
  model: WaterfallModelConfig;
  holdings: WaterfallHoldingInput[];
  /** Cumulative GP promote already allocated in earlier finalized runs up to `asOfDate` (B2). */
  priorGpPromoteCents?: number;
  /** Optional piecewise preferred-return schedules across mid-fund model versions (S4). */
  prefRateSchedulesByClass?: Map<string, PrefRatePeriod[]>;
}): WaterfallResult {
  if (options.distributableCents <= 0 || options.holdings.length === 0) {
    return {
      distributableCents: options.distributableCents,
      totalLpCents: 0,
      totalGpCents: 0,
      allocations: [],
      tierSummaries: [],
    };
  }

  if (options.model.mode === "european") {
    return runSinglePoolWaterfall(options);
  }

  // American (per-holding tranche / deal-by-deal) mode: split distributable cash pro-rata across holdings,
  // then evaluate the waterfall independently per holding with each holding's prior GP promote!
  const trancheCash = allocateProRataCents(
    options.distributableCents,
    buildHoldingWeights(options.holdings)
  );

  const allAllocations: WaterfallAllocationLine[] = [];
  const summaryByTier = new Map<number, WaterfallTierSummary>();
  let totalLp = 0;
  let totalGp = 0;

  for (const h of options.holdings) {
    const share = trancheCash.get(h.holdingId) ?? 0;
    if (share <= 0) continue;
    const sub = runSinglePoolWaterfall({
      distributableCents: share,
      asOfDate: options.asOfDate,
      model: options.model,
      holdings: [h],
      priorGpPromoteCents: h.priorGpPromoteCents ?? 0,
      prefRateSchedulesByClass: options.prefRateSchedulesByClass,
      gpHoldingId: h.holdingId,
    });
    totalLp += sub.totalLpCents;
    totalGp += sub.totalGpCents;
    allAllocations.push(...sub.allocations);
    for (const ts of sub.tierSummaries) {
      const existing = summaryByTier.get(ts.tierIndex);
      if (existing) {
        existing.allocatedCents += ts.allocatedCents;
        existing.lpCents += ts.lpCents;
        existing.gpCents += ts.gpCents;
      } else {
        summaryByTier.set(ts.tierIndex, { ...ts });
      }
    }
  }

  return {
    distributableCents: options.distributableCents,
    totalLpCents: totalLp,
    totalGpCents: totalGp,
    allocations: allAllocations,
    tierSummaries: [...summaryByTier.values()].sort((a, b) => a.tierIndex - b.tierIndex),
  };
}
