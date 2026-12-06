import { describe, expect, it } from "vitest";
import {
  parseTargetConfig,
  parseTargetsRegistry,
} from "../../src/domain/target-config.js";

describe("parseTargetConfig (cloudwarden.json)", () => {
  it("accepts a realistic cardex Target Config", () => {
    const result = parseTargetConfig({
      schema_version: 1,
      target_id: "cardex",
      plan: "paid",
      budgets: {
        monthly_usd_limit: 15,
        daily_usd_limit: 2,
        warn_at_percent: 80,
        critical_at_percent: 95,
      },
      telemetry: {
        workers: ["cardex"],
        d1_databases: ["cardex-db"],
        vectorize_indexes: ["cardex-terms"],
        analytics_engine: [
          {
            dataset: "cardex_usage",
            description: "Cardex API and AI usage events",
            dimensions: ["route", "status"],
            metrics: ["requests", "tokens"],
          },
        ],
        crons: ["*/15 * * * *"],
      },
      protected_paths: ["wrangler.jsonc", "migrations/**", ".github/**"],
    });

    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.config.target_id).toBe("cardex");
      expect(result.config.telemetry.analytics_engine[0]?.dataset).toBe(
        "cardex_usage",
      );
      expect(result.config.protected_paths).toContain("migrations/**");
    }
  });

  it("rejects secret-like keys anywhere in cloudwarden.json including arrays (ADR 0003)", () => {
    const topLevel = parseTargetConfig({
      schema_version: 1,
      target_id: "cardex",
      plan: "free",
      cloudflare_api_token: "cf_secret_123",
    });

    expect(topLevel.ok).toBe(false);
    if (!topLevel.ok) {
      expect(topLevel.errors[0]).toContain("Forbidden secret-like key");
    }

    const nestedInArray = parseTargetConfig({
      schema_version: 1,
      target_id: "cardex",
      plan: "paid",
      telemetry: {
        analytics_engine: [{ dataset: "cardex_usage", api_token: "leaked" }],
      },
    });
    expect(nestedInArray.ok).toBe(false);
    if (!nestedInArray.ok) {
      expect(nestedInArray.errors[0]).toContain("Forbidden secret-like key");
    }
  });

  it("rejects unknown keys and invalid budget thresholds", () => {
    const unknownKey = parseTargetConfig({
      schema_version: 1,
      target_id: "cardex",
      plan: "free",
      unexpected_field: true,
    });
    expect(unknownKey.ok).toBe(false);

    const invertedBudgets = parseTargetConfig({
      schema_version: 1,
      target_id: "cardex",
      plan: "paid",
      budgets: { warn_at_percent: 96, critical_at_percent: 90 },
    });
    expect(invertedBudgets.ok).toBe(false);
  });
});

describe("parseTargetsRegistry", () => {
  it("parses TARGETS_REGISTRY_JSON entries and defaults branch to main", () => {
    const entries = parseTargetsRegistry(
      JSON.stringify([
        {
          target_id: "cardex",
          github_repo: "brandon-wsc/cardex",
          cloudflare_account_id: "acc_123456",
        },
      ]),
    );

    expect(entries).toHaveLength(1);
    expect(entries[0]?.default_branch).toBe("main");
  });

  it("returns empty array when unset", () => {
    expect(parseTargetsRegistry(undefined)).toEqual([]);
    expect(parseTargetsRegistry("   ")).toEqual([]);
  });
});
