import { z } from "zod";
import defaultRateCardJson from "../../pricing/cloudflare.json" with { type: "json" };
import type { PlanTier } from "./types.js";

const billingPeriodSchema = z.enum(["day", "month"]);

const metricRateSchema = z.strictObject({
  unit_label: z.string().min(1),
  unit_divisor: z.number().positive(),
  free_allowance: z.number().nonnegative(),
  free_period: billingPeriodSchema,
  paid_included: z.number().nonnegative(),
  paid_period: billingPeriodSchema,
  overage_usd_per_unit: z.number().nonnegative(),
});

export const rateCardSchema = z.strictObject({
  schema_version: z.literal(1),
  provider: z.literal("cloudflare"),
  currency: z.literal("USD"),
  pricing_as_of: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
  disclaimer: z.string().min(1),
  sources: z.array(z.string().url()).min(1),
  metrics: z.record(z.string().min(1), metricRateSchema),
});

export type MetricRate = z.infer<typeof metricRateSchema>;
export type RateCard = z.infer<typeof rateCardSchema>;

export interface UsageEstimateInput {
  readonly metric: string;
  readonly observed_units: number;
  readonly plan: PlanTier;
  readonly rate_overrides?: Readonly<Record<string, number>>;
}

export interface UsageEstimateResult {
  readonly metric: string;
  readonly observed_units: number;
  readonly included_allowance: number;
  readonly billable_units: number;
  readonly quota_percent: number | null;
  readonly estimated_usd: number;
  readonly pricing_as_of: string;
  readonly sources: readonly string[];
  readonly is_estimate: true;
}

let cachedDefaultRateCard: RateCard | null = null;

export function loadDefaultRateCard(): RateCard {
  if (!cachedDefaultRateCard) {
    cachedDefaultRateCard = rateCardSchema.parse(defaultRateCardJson);
  }
  return cachedDefaultRateCard;
}

function roundUsd(amount: number): number {
  return Math.round(amount * 1_000_000) / 1_000_000;
}

function computeQuotaPercent(
  observed: number,
  allowance: number,
): number | null {
  if (allowance <= 0) {
    return null;
  }
  return Math.round((observed / allowance) * 10000) / 100;
}

function resolvePlanNumbers(
  rate: MetricRate,
  input: UsageEstimateInput,
): { readonly allowance: number; readonly estimatedUsd: number } {
  if (input.plan === "free") {
    return { allowance: rate.free_allowance, estimatedUsd: 0 };
  }
  const billable = Math.max(0, input.observed_units - rate.paid_included);
  const unitPrice =
    input.rate_overrides?.[input.metric] ?? rate.overage_usd_per_unit;
  return {
    allowance: rate.paid_included,
    estimatedUsd: roundUsd((billable / rate.unit_divisor) * unitPrice),
  };
}

export function estimateUsageCost(
  input: UsageEstimateInput,
  rateCard: RateCard = loadDefaultRateCard(),
): UsageEstimateResult {
  const rate = rateCard.metrics[input.metric];
  if (!rate) {
    throw new Error(`Unknown Rate Card metric: ${input.metric}`);
  }
  const { allowance, estimatedUsd } = resolvePlanNumbers(rate, input);

  return {
    metric: input.metric,
    observed_units: input.observed_units,
    included_allowance: allowance,
    billable_units: Math.max(0, input.observed_units - allowance),
    quota_percent: computeQuotaPercent(input.observed_units, allowance),
    estimated_usd: estimatedUsd,
    pricing_as_of: rateCard.pricing_as_of,
    sources: rateCard.sources,
    is_estimate: true,
  };
}
