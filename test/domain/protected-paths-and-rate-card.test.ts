import { describe, expect, it } from "vitest";
import { resolveRemediationAction } from "../../src/domain/protected-paths.js";
import {
  estimateUsageCost,
  loadDefaultRateCard,
} from "../../src/domain/rate-card.js";

describe("resolveRemediationAction (ADR 0001 Protected Paths)", () => {
  const protectedPaths = ["wrangler.jsonc", "migrations/**", ".github/**"];

  it("allows draft_pr when no changed file matches protected_paths", () => {
    const decision = resolveRemediationAction(
      ["src/handlers/search.ts", "src/cache/ttl.ts"],
      protectedPaths,
    );
    expect(decision).toEqual({
      action_kind: "draft_pr",
      matched_protected_paths: [],
    });
  });

  it("downgrades to issue when any file touches protected_paths", () => {
    const decision = resolveRemediationAction(
      ["./src/handlers/search.ts", "migrations/0002_add_index.sql"],
      protectedPaths,
    );
    expect(decision.action_kind).toBe("issue");
    expect(decision.matched_protected_paths).toEqual([
      "migrations/0002_add_index.sql",
    ]);
  });

  it("canonicalizes .. and . segments so traversal cannot bypass protected_paths", () => {
    const decision = resolveRemediationAction(
      ["src/../wrangler.jsonc", "migrations/./0003.sql"],
      protectedPaths,
    );
    expect(decision.action_kind).toBe("issue");
    expect(decision.matched_protected_paths).toEqual([
      "src/../wrangler.jsonc",
      "migrations/./0003.sql",
    ]);
  });
});

describe("Rate Card (ADR 0003)", () => {
  it("loads and validates pricing/cloudflare.json with pricing_as_of and sources", () => {
    const card = loadDefaultRateCard();
    expect(card.provider).toBe("cloudflare");
    expect(card.pricing_as_of).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    expect(card.sources.length).toBeGreaterThan(0);
    expect(card.metrics["d1_rows_read"]).toBeDefined();
  });

  it("calculates paid overage USD, quota percent, and honors overrides", () => {
    const estimate = estimateUsageCost({
      metric: "workers_requests",
      observed_units: 20_000_000,
      plan: "paid",
    });
    expect(estimate.is_estimate).toBe(true);
    expect(estimate.billable_units).toBe(10_000_000);
    expect(estimate.estimated_usd).toBe(3);
    expect(estimate.quota_percent).toBe(200);

    const overridden = estimateUsageCost({
      metric: "workers_requests",
      observed_units: 20_000_000,
      plan: "paid",
      rate_overrides: { workers_requests: 0.5 },
    });
    expect(overridden.estimated_usd).toBe(5);
  });

  it("reports $0 USD on free plan while tracking quota percentage", () => {
    const estimate = estimateUsageCost({
      metric: "d1_rows_written",
      observed_units: 80_000,
      plan: "free",
    });
    expect(estimate.estimated_usd).toBe(0);
    expect(estimate.quota_percent).toBe(80);
  });
});
