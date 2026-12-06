import { describe, expect, it, vi } from "vitest";
import type { ChannelAdapter } from "../../src/channels/types.js";
import { parseTargetConfig } from "../../src/domain/target-config.js";
import { buildDedupKey, type Finding, type Target } from "../../src/domain/types.js";
import type { Env } from "../../src/env.js";
import type { AiGatewayPort } from "../../src/ports/ai-gateway.js";
import {
  dispatchInboundEvent,
  handleDetectedFinding,
} from "../../src/runtime/incident-router.js";
import { HUMAN_DECISION_EVENT_TYPE } from "../../src/runtime/remediation-runner.js";

function makeTarget(): Target {
  const parsed = parseTargetConfig({
    schema_version: 1,
    target_id: "api-worker",
    plan: "paid",
    protected_paths: ["wrangler.jsonc"],
  });
  if (!parsed.ok) {
    throw new Error(parsed.errors.join("; "));
  }
  return {
    registry: {
      target_id: "api-worker",
      github_repo: "acme/api-worker",
      default_branch: "main",
      cloudflare_account_id: "acc-1",
    },
    config: parsed.config,
  };
}

function makeFinding(): Finding {
  return {
    finding_id: "fnd_router_1",
    target_id: "api-worker",
    signal_kind: "error_rate",
    resource: "worker:api-worker",
    dedup_key: buildDedupKey("ten_1", "api-worker", "error_rate", "worker:api-worker"),
    severity: "critical",
    title: "High 5xx rate",
    summary: "15% 5xx errors in last 15m.",
    evidence: { error_rate_percent: 15 },
    detected_at: "2026-12-06T12:00:00.000Z",
  };
}

function makeFakeDoNamespace(options: { deduplicated?: boolean; status?: string } = {}) {
  const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
    const url = new URL(typeof input === "string" ? input : input.toString());
    if (url.pathname === "/findings") {
      return Response.json({
        ok: true,
        created: !options.deduplicated,
        deduplicated: Boolean(options.deduplicated),
        snapshot: {
          tenant_id: "ten_1",
          incident: {
            incident_id: "inc_router_1",
            target_id: "api-worker",
            dedup_key: makeFinding().dedup_key,
            status: options.status ?? "open",
            thread: { channel_kind: "slack", channel_id: "", thread_id: "" },
            finding_ids: ["fnd_router_1"],
            opened_at: "2026-12-06T12:00:00.000Z",
            updated_at: "2026-12-06T12:00:00.000Z",
          },
          findings: [makeFinding()],
          active_proposal: null,
          active_workflow_id: null,
          events: [],
        },
      });
    }
    return Response.json({ ok: true });
  });

  const namespace = {
    idFromName: vi.fn((name: string) => name as unknown as DurableObjectId),
    get: vi.fn(() => ({ fetch: fetchMock }) as unknown as DurableObjectStub),
  } as unknown as DurableObjectNamespace;

  return { namespace, fetchMock };
}

describe("incident-router", () => {
  it("dispatches a new Finding, posts to Channel, triages via AI Gateway, and starts RemediationWorkflow", async () => {
    const { namespace, fetchMock } = makeFakeDoNamespace();
    const channel: ChannelAdapter = {
      channelKind: "slack",
      verifyAndParseWebhook: vi.fn(),
      postFinding: vi.fn(async () => ({
        channel_kind: "slack",
        channel_id: "C_ALERTS",
        thread_id: "1700.1",
      })),
      postProposal: vi.fn(),
      postMessage: vi.fn(),
    };
    const aiGateway: AiGatewayPort = {
      getDailyBudgetStatus: async () => ({
        date_utc: "2026-12-06",
        spent_usd: 0.1,
        cap_usd: 2.0,
        tripped: false,
      }),
      complete: async () => ({
        content: JSON.stringify({
          title: "Fix null dereference",
          root_cause: "Missing guard",
          estimated_impact: "Restores 200 OK",
          file_changes: [
            { path: "src/handler.ts", summary: "Add null check", diff: "export const ok = true;" },
          ],
        }),
        estimated_cost_usd: 0.002,
        tool_rounds_used: 0,
      }),
    };
    const workflow = { create: vi.fn(async () => ({ id: "wf" })) };

    const result = await handleDetectedFinding(
      { tenantId: "ten_1", target: makeTarget(), finding: makeFinding() },
      { incidentSession: namespace, channel, aiGateway, workflow },
    );

    expect(result.dispatched).toBe(true);
    expect(result.workflow_id).toBeDefined();
    expect(channel.postFinding).toHaveBeenCalledTimes(1);
    expect(workflow.create).toHaveBeenCalledTimes(1);
    // /findings + /thread
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("skips duplicate Findings without posting or starting workflows", async () => {
    const { namespace } = makeFakeDoNamespace({ deduplicated: true });
    const channel: ChannelAdapter = {
      channelKind: "slack",
      verifyAndParseWebhook: vi.fn(),
      postFinding: vi.fn(),
      postProposal: vi.fn(),
      postMessage: vi.fn(),
    };
    const workflow = { create: vi.fn() };

    const result = await handleDetectedFinding(
      { tenantId: "ten_1", target: makeTarget(), finding: makeFinding() },
      { incidentSession: namespace, channel, aiGateway: null, workflow },
    );

    expect(result.dispatched).toBe(false);
    expect(result.reason).toBe("deduplicated");
    expect(channel.postFinding).not.toHaveBeenCalled();
    expect(workflow.create).not.toHaveBeenCalled();
  });

  it("skips when incident is awaiting_approval and degrades cleanly without workflow when AI is unconfigured", async () => {
    const waiting = makeFakeDoNamespace({ status: "awaiting_approval" });
    const workflow = { create: vi.fn() };
    const skipped = await handleDetectedFinding(
      { tenantId: "ten_1", target: makeTarget(), finding: makeFinding() },
      { incidentSession: waiting.namespace, channel: null, aiGateway: null, workflow },
    );
    expect(skipped.dispatched).toBe(false);
    expect(skipped.reason).toBe("awaiting_approval");
    expect(workflow.create).not.toHaveBeenCalled();

    const open = makeFakeDoNamespace({ status: "open" });
    const degraded = await handleDetectedFinding(
      { tenantId: "ten_1", target: makeTarget(), finding: makeFinding() },
      { incidentSession: open.namespace, channel: null, aiGateway: null, workflow },
    );
    expect(degraded.dispatched).toBe(true);
    expect(degraded.triage?.mode).toBe("deterministic_fallback");
    expect(degraded.workflow_id).toBeUndefined();
    expect(workflow.create).not.toHaveBeenCalled();
  });

  it("routes proposal_decision inbound events to RemediationWorkflow.sendEvent", async () => {
    const sendEvent = vi.fn(async () => undefined);
    const result = await dispatchInboundEvent(
      {
        kind: "proposal_decision",
        event_id: "evt_btn_1",
        actor_id: "U_ADMIN",
        proposal_id: "prop_xyz",
        decision: "approve",
        thread: { channel_kind: "slack", channel_id: "C1", thread_id: "1700.1" },
        received_at: "2026-12-06T12:10:00.000Z",
      },
      {} as Env,
      { workflowSender: { sendEvent } },
    );

    expect(result).toEqual({
      handled: true,
      kind: "proposal_decision",
      workflow_id: "prop_xyz",
    });
    expect(sendEvent).toHaveBeenCalledWith("prop_xyz", {
      type: HUMAN_DECISION_EVENT_TYPE,
      payload: {
        event_id: "evt_btn_1",
        proposal_id: "prop_xyz",
        actor_id: "U_ADMIN",
        decision: "approve",
        received_at: "2026-12-06T12:10:00.000Z",
      },
    });
  });
});
