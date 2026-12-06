import { describe, expect, it, vi } from "vitest";
import type { ChannelAdapter } from "../../src/channels/types.js";
import { parseTargetConfig } from "../../src/domain/target-config.js";
import {
  buildDedupKey,
  type ChannelThreadRef,
  type Proposal,
  type Target,
} from "../../src/domain/types.js";
import type { GitHubAppPort } from "../../src/ports/github.js";
import {
  executeRemediationWorkflow,
  type HumanDecisionEvent,
  type IncidentSessionClient,
  type RemediationWorkflowParams,
  type WorkflowStepLike,
} from "../../src/runtime/remediation-runner.js";

function makeTarget(): Target {
  const parsed = parseTargetConfig({
    schema_version: 1,
    target_id: "billing-api",
    plan: "paid",
    protected_paths: ["wrangler.jsonc", "migrations/**"],
  });
  if (!parsed.ok) {
    throw new Error(parsed.errors.join("; "));
  }
  return {
    registry: {
      target_id: "billing-api",
      github_repo: "acme/billing-api",
      default_branch: "main",
      cloudflare_account_id: "acc-1",
    },
    config: parsed.config,
  };
}

function makeParams(proposal: Proposal): RemediationWorkflowParams {
  const thread: ChannelThreadRef = {
    channel_kind: "slack",
    channel_id: "C_OPS",
    thread_id: "1700.99",
  };
  return {
    tenant_id: "ten_1",
    incident_id: "inc_1",
    dedup_key: buildDedupKey("ten_1", "billing-api", "error_rate", "worker:billing-api"),
    proposal,
    target: makeTarget(),
    thread,
  };
}

function makeStep(
  eventOrError: HumanDecisionEvent | Error,
  recordedSteps?: string[],
): WorkflowStepLike {
  return {
    async do(name, callback) {
      recordedSteps?.push(name);
      return callback();
    },
    async waitForEvent() {
      if (eventOrError instanceof Error) {
        throw eventOrError;
      }
      return { payload: eventOrError };
    },
  };
}

function makeDeps() {
  const channel: ChannelAdapter = {
    channelKind: "slack",
    verifyAndParseWebhook: vi.fn(),
    postFinding: vi.fn(),
    postProposal: vi.fn(async () => undefined),
    postMessage: vi.fn(async () => undefined),
  };
  const github: GitHubAppPort = {
    readFile: vi.fn(),
    listRecentCommits: vi.fn(),
    createIssue: vi.fn(async () => ({
      number: 77,
      url: "https://github.com/acme/billing-api/issues/77",
    })),
    createDraftPr: vi.fn(async () => ({
      number: 88,
      url: "https://github.com/acme/billing-api/pull/88",
    })),
  };
  const incidentSession: IncidentSessionClient = {
    attachProposal: vi.fn(async () => undefined),
    recordDecision: vi.fn(async () => undefined),
    complete: vi.fn(async () => undefined),
  };
  return { channel, github, incidentSession };
}

describe("executeRemediationWorkflow", () => {
  it("opens a GitHub Draft PR when allowlisted approver approves a non-protected path", async () => {
    const proposal: Proposal = {
      proposal_id: "prop_pr_1",
      incident_id: "inc_1",
      target_id: "billing-api",
      action_kind: "draft_pr",
      matched_protected_paths: [],
      title: "Add KV cache for hot endpoint",
      root_cause: "Repeated D1 reads",
      estimated_impact: "Reduces D1 reads by 70%",
      file_changes: [
        { path: "src/cache.ts", summary: "Add cache", diff: "export const ttl = 60;" },
      ],
      created_at: "2026-12-06T12:00:00.000Z",
    };

    const deps = makeDeps();
    const steps: string[] = [];
    const result = await executeRemediationWorkflow(
      makeParams(proposal),
      makeStep(
        {
          event_id: "evt_1",
          proposal_id: "prop_pr_1",
          actor_id: "U_ALLOW",
          decision: "approve",
          received_at: "2026-12-06T12:05:00.000Z",
        },
        steps,
      ),
      {
        ...deps,
        isApproverAllowed: async (_t, _c, actor) => actor === "U_ALLOW",
      },
    );

    expect(result).toEqual({
      status: "remediated",
      proposal_id: "prop_pr_1",
      action_kind: "draft_pr",
      downgraded_to_issue: false,
      github_number: 88,
      github_url: "https://github.com/acme/billing-api/pull/88",
    });
    expect(steps).toEqual([
      "post-proposal-and-attach",
      "verify-human-decision",
      "record-approved-decision",
      "execute-github-write",
      "complete-incident-session",
      "notify-channel-result",
    ]);
    expect(deps.github.createDraftPr).toHaveBeenCalledTimes(1);
    expect(deps.github.createIssue).not.toHaveBeenCalled();
    expect(deps.channel.postProposal).toHaveBeenCalledTimes(1);
    expect(deps.incidentSession.complete).toHaveBeenCalledWith(
      expect.objectContaining({ status: "remediated" }),
    );
  });

  it("forces Protected Path downgrade to GitHub Issue even if proposal claimed draft_pr (ADR 0001)", async () => {
    const proposal: Proposal = {
      proposal_id: "prop_protected",
      incident_id: "inc_1",
      target_id: "billing-api",
      // Deliberately spoofed as draft_pr to verify defense-in-depth enforcement
      action_kind: "draft_pr",
      matched_protected_paths: [],
      title: "Alter database migration",
      root_cause: "Missing index",
      estimated_impact: "Improves query latency",
      file_changes: [
        {
          path: "migrations/0002_idx.sql",
          summary: "Add index",
          diff: "CREATE INDEX idx_x ON t(x);",
        },
      ],
      created_at: "2026-12-06T12:00:00.000Z",
    };

    const deps = makeDeps();
    const result = await executeRemediationWorkflow(
      makeParams(proposal),
      makeStep({
        event_id: "evt_2",
        proposal_id: "prop_protected",
        actor_id: "U_ALLOW",
        decision: "approve",
        received_at: "2026-12-06T12:05:00.000Z",
      }),
      {
        ...deps,
        isApproverAllowed: async () => true,
      },
    );

    expect(result).toEqual({
      status: "remediated",
      proposal_id: "prop_protected",
      action_kind: "issue",
      downgraded_to_issue: true,
      github_number: 77,
      github_url: "https://github.com/acme/billing-api/issues/77",
    });
    expect(deps.github.createIssue).toHaveBeenCalledTimes(1);
    expect(deps.github.createIssue).toHaveBeenCalledWith(
      expect.objectContaining({
        body: expect.stringContaining("```diff\nCREATE INDEX idx_x ON t(x);\n```"),
      }),
    );
    expect(deps.github.createDraftPr).not.toHaveBeenCalled();
  });

  it("blocks non-allowlisted approvers and performs zero GitHub writes", async () => {
    const proposal: Proposal = {
      proposal_id: "prop_3",
      incident_id: "inc_1",
      target_id: "billing-api",
      action_kind: "draft_pr",
      matched_protected_paths: [],
      title: "Fix retry loop",
      root_cause: "Unbounded retry",
      estimated_impact: "Stops cost spike",
      file_changes: [{ path: "src/retry.ts", summary: "Cap retries", diff: "export const max = 3;" }],
      created_at: "2026-12-06T12:00:00.000Z",
    };

    const deps = makeDeps();
    const result = await executeRemediationWorkflow(
      makeParams(proposal),
      makeStep({
        event_id: "evt_3",
        proposal_id: "prop_3",
        actor_id: "U_RANDOM",
        decision: "approve",
        received_at: "2026-12-06T12:05:00.000Z",
      }),
      {
        ...deps,
        isApproverAllowed: async () => false,
      },
    );

    expect(result).toEqual({
      status: "rejected",
      proposal_id: "prop_3",
      reason: "approver_not_allowed",
    });
    expect(deps.github.createDraftPr).not.toHaveBeenCalled();
    expect(deps.github.createIssue).not.toHaveBeenCalled();
    expect(deps.incidentSession.complete).toHaveBeenCalledWith(
      expect.objectContaining({ status: "open" }),
    );
  });

  it("handles dismissal and timeout cleanly without GitHub writes", async () => {
    const proposal: Proposal = {
      proposal_id: "prop_4",
      incident_id: "inc_1",
      target_id: "billing-api",
      action_kind: "issue",
      matched_protected_paths: [],
      title: "Check cron schedule",
      root_cause: "Overlap",
      estimated_impact: "Low",
      file_changes: [],
      created_at: "2026-12-06T12:00:00.000Z",
    };

    const dismissDeps = makeDeps();
    const dismissed = await executeRemediationWorkflow(
      makeParams(proposal),
      makeStep({
        event_id: "evt_4",
        proposal_id: "prop_4",
        actor_id: "U_ALLOW",
        decision: "dismiss",
        received_at: "2026-12-06T12:05:00.000Z",
      }),
      { ...dismissDeps, isApproverAllowed: async () => true },
    );
    expect(dismissed).toEqual({
      status: "dismissed",
      proposal_id: "prop_4",
      actor_id: "U_ALLOW",
    });
    expect(dismissDeps.github.createIssue).not.toHaveBeenCalled();
    expect(dismissDeps.github.createDraftPr).not.toHaveBeenCalled();

    const timeoutDeps = makeDeps();
    const timedOut = await executeRemediationWorkflow(
      makeParams(proposal),
      makeStep(new Error("timeout")),
      { ...timeoutDeps, isApproverAllowed: async () => true },
    );
    expect(timedOut).toEqual({
      status: "timed_out",
      proposal_id: "prop_4",
    });
    expect(timeoutDeps.github.createIssue).not.toHaveBeenCalled();
    expect(timeoutDeps.incidentSession.complete).toHaveBeenCalledWith(
      expect.objectContaining({ status: "open" }),
    );
  });
});
