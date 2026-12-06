import type { DailyBudgetStatus } from "../ports/ai-gateway.js";
import type { TenantStore } from "../ports/tenant-store.js";

export const DEFAULT_GLOBAL_AI_DAILY_BUDGET_USD = 5.0;
export const DEFAULT_TENANT_AI_DAILY_BUDGET_USD = 2.0;

export interface AiSpendStore {
  getTenantSpend(tenantId: string, dateUtc: string): Promise<number>;
  getGlobalSpend(dateUtc: string): Promise<number>;
  recordTenantSpend(
    tenantId: string,
    dateUtc: string,
    deltaUsd: number,
  ): Promise<number>;
}

export class TenantStoreAiSpendAdapter implements AiSpendStore {
  readonly #store: TenantStore;

  constructor(store: TenantStore) {
    this.#store = store;
  }

  getTenantSpend(tenantId: string, dateUtc: string): Promise<number> {
    return this.#store.getAiDailySpend(tenantId, dateUtc);
  }

  getGlobalSpend(dateUtc: string): Promise<number> {
    return this.#store.getGlobalAiDailySpend(dateUtc);
  }

  recordTenantSpend(
    tenantId: string,
    dateUtc: string,
    deltaUsd: number,
  ): Promise<number> {
    return this.#store.recordAiDailySpend(tenantId, dateUtc, deltaUsd);
  }
}

export class MemoryAiSpendStore implements AiSpendStore {
  readonly #spend = new Map<string, number>();

  async getTenantSpend(tenantId: string, dateUtc: string): Promise<number> {
    return this.#spend.get(`${tenantId}:${dateUtc}`) ?? 0;
  }

  async getGlobalSpend(dateUtc: string): Promise<number> {
    let total = 0;
    for (const [key, amount] of this.#spend.entries()) {
      if (key.endsWith(`:${dateUtc}`)) {
        total += amount;
      }
    }
    return total;
  }

  async recordTenantSpend(
    tenantId: string,
    dateUtc: string,
    deltaUsd: number,
  ): Promise<number> {
    const key = `${tenantId}:${dateUtc}`;
    const next = (this.#spend.get(key) ?? 0) + Math.max(0, deltaUsd);
    this.#spend.set(key, next);
    return next;
  }
}

export interface BudgetEvaluation extends DailyBudgetStatus {
  readonly tenant_spent_usd: number;
  readonly tenant_cap_usd: number;
  readonly global_spent_usd: number;
  readonly global_cap_usd: number;
  readonly reason?: "tenant_cap_reached" | "global_cap_reached";
}

export function parseBudgetUsd(
  raw: string | undefined,
  fallbackUsd: number,
): number {
  if (!raw) {
    return fallbackUsd;
  }
  const parsed = Number(raw);
  if (!Number.isFinite(parsed) || parsed < 0) {
    return fallbackUsd;
  }
  return parsed;
}

export function formatUtcDate(nowMs: number): string {
  return new Date(nowMs).toISOString().slice(0, 10);
}

function resolveBudgetReason(
  tenantSpent: number,
  tenantCap: number,
  globalSpent: number,
  globalCap: number,
): "tenant_cap_reached" | "global_cap_reached" | undefined {
  if (globalSpent >= globalCap) {
    return "global_cap_reached";
  }
  if (tenantSpent >= tenantCap) {
    return "tenant_cap_reached";
  }
  return undefined;
}

export interface AiBudgetGuardConfig {
  readonly tenantId: string;
  readonly tenantCapUsd: number;
  readonly globalCapUsd: number;
  readonly spendStore: AiSpendStore;
  readonly nowMs?: () => number;
}

/**
 * Self-budget circuit breaker enforcing both per-Tenant and global daily USD caps
 * (ADR 0004 & ADR 0005).
 */
export class AiBudgetGuard {
  readonly #config: AiBudgetGuardConfig;
  readonly #nowMs: () => number;

  constructor(config: AiBudgetGuardConfig) {
    this.#config = config;
    this.#nowMs = config.nowMs ?? Date.now;
  }

  async evaluate(): Promise<BudgetEvaluation> {
    const dateUtc = formatUtcDate(this.#nowMs());
    const [tenantSpent, globalSpent] = await Promise.all([
      this.#config.spendStore.getTenantSpend(this.#config.tenantId, dateUtc),
      this.#config.spendStore.getGlobalSpend(dateUtc),
    ]);
    const reason = resolveBudgetReason(
      tenantSpent,
      this.#config.tenantCapUsd,
      globalSpent,
      this.#config.globalCapUsd,
    );
    return {
      date_utc: dateUtc,
      spent_usd: tenantSpent,
      cap_usd: Math.min(this.#config.tenantCapUsd, this.#config.globalCapUsd),
      tripped: reason !== undefined,
      tenant_spent_usd: tenantSpent,
      tenant_cap_usd: this.#config.tenantCapUsd,
      global_spent_usd: globalSpent,
      global_cap_usd: this.#config.globalCapUsd,
      ...(reason ? { reason } : {}),
    };
  }

  async recordSpend(deltaUsd: number): Promise<number> {
    const dateUtc = formatUtcDate(this.#nowMs());
    const safeDelta = Number.isFinite(deltaUsd) ? Math.max(0, deltaUsd) : 0;
    return this.#config.spendStore.recordTenantSpend(
      this.#config.tenantId,
      dateUtc,
      safeDelta,
    );
  }
}
