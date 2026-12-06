import {
  estimateUsageCost,
  loadDefaultRateCard,
  type RateCard,
  type UsageEstimateResult,
} from "../domain/rate-card.js";
import type { TargetConfig } from "../domain/target-config.js";
import {
  buildDedupKey,
  type CostEstimateSummary,
  type Finding,
  type FindingSeverity,
  type TargetRegistryEntry,
} from "../domain/types.js";
import type {
  AnalyticsEngineRow,
  CloudflareTelemetryPort,
  D1UsagePoint,
  TimeWindow,
  WorkerUsagePoint,
} from "../ports/cloudflare-telemetry.js";

const MIN_REQUESTS_FOR_ERROR_RATE = 20;
const ERROR_RATE_WARN_PERCENT = 5;
const ERROR_RATE_CRITICAL_PERCENT = 15;
const SAFE_DATASET_PATTERN = /^[A-Za-z0-9_]+$/;

export interface DatasetTelemetryPoint {
  readonly dataset: string;
  readonly rows_read: number;
  readonly rows: readonly AnalyticsEngineRow[];
}

export interface TelemetrySnapshot {
  readonly workers: readonly WorkerUsagePoint[];
  readonly d1: readonly D1UsagePoint[];
  readonly analytics_engine: readonly DatasetTelemetryPoint[];
}

export interface EvaluateTelemetryInput {
  readonly tenantId: string;
  readonly target: TargetRegistryEntry;
  readonly config: TargetConfig;
  readonly snapshot: TelemetrySnapshot;
  readonly detectedAtIso: string;
  readonly rateCard?: RateCard;
}

function toCostSummary(estimate: UsageEstimateResult): CostEstimateSummary {
  return {
    estimated_usd: estimate.estimated_usd,
    quota_percent: estimate.quota_percent,
    pricing_as_of: estimate.pricing_as_of,
    is_estimate: true,
  };
}

function classifyPercent(
  percent: number,
  warnAt: number,
  criticalAt: number,
): FindingSeverity | null {
  if (percent >= criticalAt) {
    return "critical";
  }
  return percent >= warnAt ? "warning" : null;
}

function evaluateWorkerErrors(
  input: EvaluateTelemetryInput,
): readonly Finding[] {
  const findings: Finding[] = [];
  for (const w of input.snapshot.workers) {
    if (w.requests < MIN_REQUESTS_FOR_ERROR_RATE) {
      continue;
    }
    const ratePct = Math.round((w.errors / w.requests) * 10000) / 100;
    const severity = classifyPercent(
      ratePct,
      ERROR_RATE_WARN_PERCENT,
      ERROR_RATE_CRITICAL_PERCENT,
    );
    if (!severity) {
      continue;
    }
    const dedupKey = buildDedupKey(
      input.tenantId,
      input.target.target_id,
      "error_rate",
      w.script_name,
    );
    findings.push({
      finding_id: `fnd:${dedupKey}:${input.detectedAtIso}`,
      target_id: input.target.target_id,
      signal_kind: "error_rate",
      resource: w.script_name,
      dedup_key: dedupKey,
      severity,
      title: `Worker ${w.script_name} error rate ${ratePct}%`,
      summary: `${w.errors} errors out of ${w.requests} requests (${ratePct}%).`,
      evidence: {
        script_name: w.script_name,
        requests: w.requests,
        errors: w.errors,
        error_rate_percent: ratePct,
      },
      detected_at: input.detectedAtIso,
    });
  }
  return findings;
}

interface MetricObservation {
  readonly metric: string;
  readonly resource: string;
  readonly observedUnits: number;
}

function buildMetricObservations(
  snapshot: TelemetrySnapshot,
): readonly MetricObservation[] {
  const list: MetricObservation[] = [];
  for (const w of snapshot.workers) {
    list.push({
      metric: "workers_requests",
      resource: `worker:${w.script_name}:requests`,
      observedUnits: w.requests,
    });
    list.push({
      metric: "workers_cpu_ms",
      resource: `worker:${w.script_name}:cpu_ms`,
      observedUnits: w.cpu_time_ms,
    });
  }
  for (const db of snapshot.d1) {
    list.push({
      metric: "d1_rows_read",
      resource: `d1:${db.database_name}:rows_read`,
      observedUnits: db.rows_read,
    });
    list.push({
      metric: "d1_rows_written",
      resource: `d1:${db.database_name}:rows_written`,
      observedUnits: db.rows_written,
    });
  }
  return list;
}

function evaluateQuotaAndCosts(
  input: EvaluateTelemetryInput,
  rateCard: RateCard,
): { readonly findings: readonly Finding[]; readonly totalEstimatedUsd: number } {
  const findings: Finding[] = [];
  let totalUsd = 0;

  for (const obs of buildMetricObservations(input.snapshot)) {
    const estimate = estimateUsageCost(
      {
        metric: obs.metric,
        observed_units: obs.observedUnits,
        plan: input.config.plan,
        rate_overrides: input.config.rate_card_overrides,
      },
      rateCard,
    );
    totalUsd += estimate.estimated_usd;
    if (estimate.quota_percent === null) {
      continue;
    }
    const severity = classifyPercent(
      estimate.quota_percent,
      input.config.budgets.warn_at_percent,
      input.config.budgets.critical_at_percent,
    );
    if (!severity) {
      continue;
    }
    const dedupKey = buildDedupKey(
      input.tenantId,
      input.target.target_id,
      "quota_runway",
      obs.resource,
    );
    findings.push({
      finding_id: `fnd:${dedupKey}:${input.detectedAtIso}`,
      target_id: input.target.target_id,
      signal_kind: "quota_runway",
      resource: obs.resource,
      dedup_key: dedupKey,
      severity,
      title: `${obs.metric} reached ${estimate.quota_percent}% of allowance`,
      summary: `Observed ${obs.observedUnits} units vs included ${estimate.included_allowance} (est. $${estimate.estimated_usd.toFixed(4)}).`,
      evidence: {
        metric: obs.metric,
        observed_units: obs.observedUnits,
        included_allowance: estimate.included_allowance,
        quota_percent: estimate.quota_percent,
      },
      cost_estimate: toCostSummary(estimate),
      detected_at: input.detectedAtIso,
    });
  }

  return {
    findings,
    totalEstimatedUsd: Math.round(totalUsd * 1_000_000) / 1_000_000,
  };
}

function evaluateBudgetLimit(
  input: EvaluateTelemetryInput,
  rateCard: RateCard,
  totalEstimatedUsd: number,
  period: "daily" | "monthly",
  limitUsd: number | undefined,
): Finding | null {
  if (!limitUsd || limitUsd <= 0) {
    return null;
  }
  const pct = Math.round((totalEstimatedUsd / limitUsd) * 10000) / 100;
  const severity = classifyPercent(
    pct,
    input.config.budgets.warn_at_percent,
    input.config.budgets.critical_at_percent,
  );
  if (!severity) {
    return null;
  }
  const resource = `budget:${period}`;
  const dedupKey = buildDedupKey(
    input.tenantId,
    input.target.target_id,
    "cost_budget",
    resource,
  );
  return {
    finding_id: `fnd:${dedupKey}:${input.detectedAtIso}`,
    target_id: input.target.target_id,
    signal_kind: "cost_budget",
    resource,
    dedup_key: dedupKey,
    severity,
    title: `${period} USD budget at ${pct}% ($${totalEstimatedUsd.toFixed(2)} / $${limitUsd.toFixed(2)})`,
    summary: `Estimated Cloudflare spend reached ${pct}% of the configured ${period} USD limit (pricing as of ${rateCard.pricing_as_of}).`,
    evidence: {
      period,
      estimated_usd: totalEstimatedUsd,
      limit_usd: limitUsd,
      budget_percent: pct,
    },
    cost_estimate: {
      estimated_usd: totalEstimatedUsd,
      quota_percent: pct,
      pricing_as_of: rateCard.pricing_as_of,
      is_estimate: true,
    },
    detected_at: input.detectedAtIso,
  };
}

/**
 * Deterministic FinOps & AIOps evaluation — strictly zero LLM calls (ADR 0004).
 */
export function evaluateTelemetry(
  input: EvaluateTelemetryInput,
): readonly Finding[] {
  const rateCard = input.rateCard ?? loadDefaultRateCard();
  const errorFindings = evaluateWorkerErrors(input);
  const { findings: quotaFindings, totalEstimatedUsd } = evaluateQuotaAndCosts(
    input,
    rateCard,
  );
  const dailyBudget = evaluateBudgetLimit(
    input,
    rateCard,
    totalEstimatedUsd,
    "daily",
    input.config.budgets.daily_usd_limit,
  );
  const monthlyBudget = evaluateBudgetLimit(
    input,
    rateCard,
    totalEstimatedUsd,
    "monthly",
    input.config.budgets.monthly_usd_limit,
  );

  return [
    ...errorFindings,
    ...quotaFindings,
    ...(dailyBudget ? [dailyBudget] : []),
    ...(monthlyBudget ? [monthlyBudget] : []),
  ];
}

async function queryConfiguredDatasets(
  telemetry: CloudflareTelemetryPort,
  accountId: string,
  config: TargetConfig,
): Promise<readonly DatasetTelemetryPoint[]> {
  const points: DatasetTelemetryPoint[] = [];
  for (const ds of config.telemetry.analytics_engine) {
    if (!SAFE_DATASET_PATTERN.test(ds.dataset)) {
      continue;
    }
    const sql = `SELECT count() AS events FROM ${ds.dataset} WHERE timestamp >= NOW() - INTERVAL '15' MINUTE`;
    const result = await telemetry.queryAnalyticsEngineSql(accountId, sql);
    points.push({
      dataset: ds.dataset,
      rows_read: result.rows_read,
      rows: result.rows,
    });
  }
  return points;
}

export async function collectTargetTelemetry(
  telemetry: CloudflareTelemetryPort,
  accountId: string,
  config: TargetConfig,
  window: TimeWindow,
): Promise<TelemetrySnapshot> {
  const [workers, d1, analyticsEngine] = await Promise.all([
    telemetry.fetchWorkerUsage(accountId, config.telemetry.workers, window),
    telemetry.fetchD1Usage(accountId, config.telemetry.d1_databases, window),
    queryConfiguredDatasets(telemetry, accountId, config),
  ]);
  return { workers, d1, analytics_engine: analyticsEngine };
}
