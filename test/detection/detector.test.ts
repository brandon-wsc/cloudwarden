import { describe, expect, it } from "vitest";
import { runScheduledDetection } from "../../src/detection/cron-runner.js";
import { evaluateTelemetry } from "../../src/detection/detector.js";
import type { TargetConfig } from "../../src/domain/target-config.js";
import type { TargetRegistryEntry } from "../../src/domain/types.js";
import type { Env } from "../../src/env.js";
import type { CloudflareTelemetryPort } from "../../src/ports/cloudflare-telemetry.js";
import type { GitHubAppPort } from "../../src/ports/github.js";
import type { TenantStore } from "../../src/ports/tenant-store.js";

const SAMPLE_TARGET: TargetRegistryEntry = {
  target_id: "cardex",
  github_repo: "brandon-wsc/cardex",
  default_branch: "main",
  cloudflare_account_id: "acct_1",
};

const FREE_CONFIG: TargetConfig = {
  schema_version: 1,
  target_id: "cardex",
  plan: "free",
  budgets: { warn_at_percent: 80, critical_at_percent: 95 },
  telemetry: {
    workers: ["cardex-api"],
    d1_databases: ["cardex-db"],
    vectorize_indexes: [],
    analytics_engine: [],
    crons: [],
  },
  protected_paths: ["src/auth/**"],
};

describe("Deterministic FinOps & AIOps detector", () => {
  it("emits Tenant-scoped Findings for Worker error spikes and free-tier D1 quota runway", () => {
    const findings = evaluateTelemetry({
      tenantId: "ten_1",
      target: SAMPLE_TARGET,
      config: FREE_CONFIG,
      detectedAtIso: "2026-12-06T12:00:00.000Z",
      snapshot: {
        workers: [
          {
            script_name: "cardex-api",
            requests: 1000,
            errors: 200, // 20% -> critical
            cpu_time_ms: 500,
            subrequests: 50,
          },
        ],
        d1: [
          {
            database_name: "cardex-db",
            rows_read: 4_500_000, // 90% of 5M free daily allowance -> warning
            rows_written: 98_000, // 98% of 100k free daily allowance -> critical
            read_queries: 500,
            write_queries: 100,
          },
        ],
        analytics_engine: [],
      },
    });

    const byKey = new Map(findings.map((f) => [f.dedup_key, f]));
    expect(byKey.get("ten_1:cardex:error_rate:cardex-api")?.severity).toBe(
      "critical",
    );
    expect(
      byKey.get("ten_1:cardex:quota_runway:d1:cardex-db:rows_read")?.severity,
    ).toBe("warning");
    expect(
      byKey.get("ten_1:cardex:quota_runway:d1:cardex-db:rows_written")
        ?.severity,
    ).toBe("critical");
    expect(
      byKey.get("ten_1:cardex:quota_runway:d1:cardex-db:rows_written")
        ?.cost_estimate?.is_estimate,
    ).toBe(true);
  });

  it("emits paid-plan daily USD budget Findings with Rate Card pricing_as_of", () => {
    const paidConfig: TargetConfig = {
      ...FREE_CONFIG,
      plan: "paid",
      budgets: {
        daily_usd_limit: 5,
        warn_at_percent: 80,
        critical_at_percent: 95,
      },
    };
    const findings = evaluateTelemetry({
      tenantId: "ten_paid",
      target: SAMPLE_TARGET,
      config: paidConfig,
      detectedAtIso: "2026-12-06T12:00:00.000Z",
      snapshot: {
        workers: [],
        d1: [
          {
            database_name: "cardex-db",
            rows_read: 0,
            // 50M included + 5M billable at $1/M = $5.00 -> 100% of $5 daily limit -> critical
            rows_written: 55_000_000,
            read_queries: 0,
            write_queries: 1000,
          },
        ],
        analytics_engine: [],
      },
    });

    const budgetFinding = findings.find((f) => f.signal_kind === "cost_budget");
    expect(budgetFinding?.severity).toBe("critical");
    expect(budgetFinding?.dedup_key).toBe(
      "ten_paid:cardex:cost_budget:budget:daily",
    );
    expect(budgetFinding?.cost_estimate?.estimated_usd).toBe(5);
    expect(budgetFinding?.cost_estimate?.pricing_as_of).toBe("2026-12-01");
  });

  it("isolates per-Target failures in scheduled Cron runner", async () => {
    const env: Env = {
      INCIDENT_SESSION: {} as DurableObjectNamespace,
      REMEDIATION_WORKFLOW: {} as Workflow,
      CLOUDFLARE_API_TOKEN: "cf-ro-token",
      GITHUB_INSTALLATION_ID: "9001",
      TARGETS_REGISTRY_JSON: JSON.stringify([
        SAMPLE_TARGET,
        {
          target_id: "broken-target",
          github_repo: "brandon-wsc/broken",
          default_branch: "main",
          cloudflare_account_id: "acct_broken",
        },
      ]),
    };

    const mockTelemetry: CloudflareTelemetryPort = {
      fetchWorkerUsage: async (accountId) => {
        if (accountId === "acct_broken") {
          throw new Error("Simulated Cloudflare API timeout");
        }
        return [
          {
            script_name: "cardex-api",
            requests: 200,
            errors: 20, // 10% -> warning
            cpu_time_ms: 50,
            subrequests: 10,
          },
        ];
      },
      fetchD1Usage: async () => [],
      queryAnalyticsEngineSql: async () => ({ rows: [], rows_read: 0 }),
    };

    const mockGitHub: GitHubAppPort = {
      readFile: async () => ({
        path: "cloudwarden.json",
        sha: "sha1",
        content: JSON.stringify(FREE_CONFIG),
      }),
      listRecentCommits: async () => [],
      createIssue: async () => ({ number: 1, url: "https://github.com/o/r/issues/1" }),
      createDraftPr: async () => ({ number: 2, url: "https://github.com/o/r/pull/2" }),
    };

    const result = await runScheduledDetection(env, {
      createTelemetryPort: () => mockTelemetry,
      createGitHubPort: () => mockGitHub,
      nowMs: () => Date.parse("2026-12-06T12:00:00.000Z"),
    });

    expect(result.evaluated_targets).toBe(2);
    expect(result.total_findings).toBe(1);
    expect(
      result.results.find((r) => r.target_id === "cardex")?.findings,
    ).toHaveLength(1);
    expect(
      result.results.find((r) => r.target_id === "broken-target")?.error,
    ).toContain("Simulated Cloudflare API timeout");
  });

  it("isolates decryption errors across Tenants in multi-tenant Cron batch", async () => {
    const env: Env = {
      INCIDENT_SESSION: {} as DurableObjectNamespace,
      REMEDIATION_WORKFLOW: {} as Workflow,
    };

    const mockStore = {
      listTenants: async () => [
        {
          tenant_id: "ten_corrupt",
          slug: "corrupt",
          display_name: "Corrupt",
          owner_github_user_id: "1",
          owner_github_login: "corrupt",
          ai_daily_budget_usd: 2,
          created_at: "2026-12-06T00:00:00Z",
          updated_at: "2026-12-06T00:00:00Z",
        },
        {
          tenant_id: "ten_healthy",
          slug: "healthy",
          display_name: "Healthy",
          owner_github_user_id: "2",
          owner_github_login: "healthy",
          ai_daily_budget_usd: 2,
          created_at: "2026-12-06T00:00:00Z",
          updated_at: "2026-12-06T00:00:00Z",
        },
      ],
      listTargets: async (tenantId: string) => [
        {
          ...SAMPLE_TARGET,
          target_id: tenantId === "ten_corrupt" ? "bad-app" : "good-app",
          cloudflare_account_id:
            tenantId === "ten_corrupt" ? "acct_bad" : "acct_good",
        },
      ],
      listConnections: async () => [],
      getConnectionSecret: async (tenantId: string) => {
        if (tenantId === "ten_corrupt") {
          throw new Error("AES-GCM authentication tag mismatch");
        }
        return "cf-ro-good-token";
      },
    } as unknown as TenantStore;

    const mockTelemetry: CloudflareTelemetryPort = {
      fetchWorkerUsage: async () => [],
      fetchD1Usage: async () => [],
      queryAnalyticsEngineSql: async () => ({ rows: [], rows_read: 0 }),
    };

    const result = await runScheduledDetection(env, {
      store: mockStore,
      createTelemetryPort: () => mockTelemetry,
      nowMs: () => Date.parse("2026-12-06T12:00:00.000Z"),
    });

    expect(result.evaluated_targets).toBe(2);
    expect(
      result.results.find((r) => r.tenant_id === "ten_corrupt")?.error,
    ).toContain("AES-GCM authentication tag mismatch");
    expect(
      result.results.find((r) => r.tenant_id === "ten_healthy")?.error,
    ).toBeUndefined();
  });
});
