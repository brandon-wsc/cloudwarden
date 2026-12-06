import { describe, expect, it, vi } from "vitest";
import {
  AiBudgetExhaustedError,
  CloudflareAiGatewayClient,
} from "../../src/adapters/ai-gateway.js";
import { AiBudgetGuard, MemoryAiSpendStore } from "../../src/ai/budget-guard.js";
import { triageFinding } from "../../src/ai/triage.js";
import { parseTargetConfig } from "../../src/domain/target-config.js";
import { buildDedupKey, type Finding, type Target } from "../../src/domain/types.js";
import { createDefaultToolRegistry } from "../../src/tools/registry.js";

function makeTarget(): Target {
  const parsed = parseTargetConfig({
    schema_version: 1,
    target_id: "my-worker",
    plan: "paid",
    protected_paths: ["wrangler.jsonc", "migrations/**"],
  });
  if (!parsed.ok) {
    throw new Error(parsed.errors.join("; "));
  }
  return {
    registry: {
      target_id: "my-worker",
      github_repo: "acme/my-worker",
      default_branch: "main",
      cloudflare_account_id: "acc-123",
    },
    config: parsed.config,
  };
}

function makeFinding(): Finding {
  return {
    finding_id: "fnd_001",
    target_id: "my-worker",
    signal_kind: "error_rate",
    resource: "worker:my-worker",
    dedup_key: buildDedupKey("ten_1", "my-worker", "error_rate", "worker:my-worker"),
    severity: "critical",
    title: "5xx error spike",
    summary: "Error rate reached 12% over 15m.",
    evidence: { error_rate_percent: 12 },
    detected_at: "2026-12-06T12:00:00.000Z",
  };
}

describe("AiBudgetGuard & CloudflareAiGatewayClient", () => {
  it("trips on per-Tenant cap and global cap independently", async () => {
    const store = new MemoryAiSpendStore();
    const nowMs = () => Date.parse("2026-12-06T12:00:00.000Z");

    const tenantA = new AiBudgetGuard({
      tenantId: "ten_a",
      tenantCapUsd: 1.0,
      globalCapUsd: 1.5,
      spendStore: store,
      nowMs,
    });
    const tenantB = new AiBudgetGuard({
      tenantId: "ten_b",
      tenantCapUsd: 1.0,
      globalCapUsd: 1.5,
      spendStore: store,
      nowMs,
    });

    await tenantA.recordSpend(1.0);
    const evalA = await tenantA.evaluate();
    expect(evalA.tripped).toBe(true);
    expect(evalA.reason).toBe("tenant_cap_reached");

    const evalB1 = await tenantB.evaluate();
    expect(evalB1.tripped).toBe(false);

    await tenantB.recordSpend(0.6);
    const evalB2 = await tenantB.evaluate();
    expect(evalB2.tripped).toBe(true);
    expect(evalB2.reason).toBe("global_cap_reached");
  });

  it("refuses LLM calls when daily budget is exhausted (zero fetch calls)", async () => {
    const store = new MemoryAiSpendStore();
    const nowMs = () => Date.parse("2026-12-06T12:00:00.000Z");
    const guard = new AiBudgetGuard({
      tenantId: "ten_1",
      tenantCapUsd: 0.5,
      globalCapUsd: 5.0,
      spendStore: store,
      nowMs,
    });
    await guard.recordSpend(0.5);

    const fetchFn = vi.fn<typeof fetch>();
    const client = new CloudflareAiGatewayClient({
      gatewayUrl: "https://gateway.ai.cloudflare.com/v1/acc/gw/compat",
      gatewayToken: "tok",
      budgetGuard: guard,
      fetchFn,
    });

    await expect(
      client.complete({
        incident_id: "inc_1",
        messages: [{ role: "user", content: "triage" }],
        max_tool_rounds: 2,
      }),
    ).rejects.toBeInstanceOf(AiBudgetExhaustedError);
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it("executes shared tools and enforces the per-incident tool-round cap", async () => {
    const store = new MemoryAiSpendStore();
    const guard = new AiBudgetGuard({
      tenantId: "ten_1",
      tenantCapUsd: 2.0,
      globalCapUsd: 5.0,
      spendStore: store,
      nowMs: () => Date.parse("2026-12-06T12:00:00.000Z"),
    });

    const fetchFn = vi.fn<typeof fetch>(async () =>
      new Response(
        JSON.stringify({
          choices: [
            {
              message: {
                content: null,
                tool_calls: [
                  {
                    id: "call_1",
                    function: { name: "list_targets", arguments: "{}" },
                  },
                ],
              },
            },
          ],
          usage: { prompt_tokens: 1000, completion_tokens: 200 },
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      ),
    );

    const client = new CloudflareAiGatewayClient({
      gatewayUrl: "https://gateway.ai.cloudflare.com/v1/acc/gw/compat",
      gatewayToken: "tok",
      budgetGuard: guard,
      toolRegistry: createDefaultToolRegistry(),
      toolContext: { targets: [makeTarget().registry] },
      fetchFn,
    });

    const result = await client.complete({
      incident_id: "inc_loop",
      messages: [{ role: "user", content: "loop forever" }],
      max_tool_rounds: 2,
    });

    expect(result.tool_rounds_used).toBe(2);
    // Initial round + 2 tool follow-up rounds = 3 HTTP requests total.
    expect(fetchFn).toHaveBeenCalledTimes(3);
    expect(result.estimated_cost_usd).toBeGreaterThan(0);
    expect(await store.getTenantSpend("ten_1", "2026-12-06")).toBeGreaterThan(0);
  });
});

describe("triageFinding", () => {
  it("degrades to deterministic fallback when AI Gateway is unconfigured or budget is tripped", async () => {
    const target = makeTarget();
    const finding = makeFinding();

    const noGateway = await triageFinding({
      incidentId: "inc_1",
      target,
      finding,
      aiGateway: null,
    });
    expect(noGateway.mode).toBe("deterministic_fallback");
    expect(noGateway.fallback_reason).toBe("ai_gateway_not_configured");

    const store = new MemoryAiSpendStore();
    const guard = new AiBudgetGuard({
      tenantId: "ten_1",
      tenantCapUsd: 0.1,
      globalCapUsd: 5.0,
      spendStore: store,
      nowMs: () => Date.parse("2026-12-06T12:00:00.000Z"),
    });
    await guard.recordSpend(0.2);

    const fetchFn = vi.fn<typeof fetch>();
    const exhaustedGateway = new CloudflareAiGatewayClient({
      gatewayUrl: "https://gateway.ai.cloudflare.com/v1/acc/gw/compat",
      gatewayToken: "tok",
      budgetGuard: guard,
      fetchFn,
    });

    const degraded = await triageFinding({
      incidentId: "inc_1",
      target,
      finding,
      aiGateway: exhaustedGateway,
    });
    expect(degraded.mode).toBe("deterministic_fallback");
    expect(degraded.fallback_reason).toBe("daily_budget_exhausted");
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it("downgrades Proposal action_kind to issue when AI suggests a protected path", async () => {
    const store = new MemoryAiSpendStore();
    const guard = new AiBudgetGuard({
      tenantId: "ten_1",
      tenantCapUsd: 2.0,
      globalCapUsd: 5.0,
      spendStore: store,
      nowMs: () => Date.parse("2026-12-06T12:00:00.000Z"),
    });

    const fetchFn = vi.fn<typeof fetch>(async () =>
      new Response(
        JSON.stringify({
          choices: [
            {
              message: {
                content: JSON.stringify({
                  title: "Adjust wrangler compatibility flags",
                  root_cause: "Outdated worker runtime binding",
                  estimated_impact: "Reduces 5xx rate to <0.1%",
                  file_changes: [
                    {
                      path: "wrangler.jsonc",
                      summary: "Update compatibility flag",
                      diff: '{"name":"my-worker"}',
                    },
                  ],
                }),
              },
            },
          ],
          usage: { prompt_tokens: 500, completion_tokens: 150 },
        }),
        { status: 200 },
      ),
    );

    const client = new CloudflareAiGatewayClient({
      gatewayUrl: "https://gateway.ai.cloudflare.com/v1/acc/gw/compat",
      gatewayToken: "tok",
      budgetGuard: guard,
      fetchFn,
    });

    const result = await triageFinding({
      incidentId: "inc_1",
      target: makeTarget(),
      finding: makeFinding(),
      aiGateway: client,
      proposalId: "prop_fixed",
    });

    expect(result.mode).toBe("ai_triage");
    expect(result.proposal?.action_kind).toBe("issue");
    expect(result.proposal?.matched_protected_paths).toEqual(["wrangler.jsonc"]);
  });
});
