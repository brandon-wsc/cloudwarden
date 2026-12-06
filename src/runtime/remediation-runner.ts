import { z } from "zod";
import type { ChannelAdapter } from "../channels/types.js";
import { resolveRemediationAction } from "../domain/protected-paths.js";
import type {
  ChannelKind,
  ChannelThreadRef,
  DedupKey,
  Proposal,
  RemediationActionKind,
  Target,
} from "../domain/types.js";
import type { GitHubAppPort, GitHubWriteResult } from "../ports/github.js";

export const HUMAN_DECISION_EVENT_TYPE = "human-decision";
export const APPROVAL_TIMEOUT = "24 hours";

export interface RemediationWorkflowParams {
  readonly tenant_id: string;
  readonly incident_id: string;
  readonly dedup_key: DedupKey;
  readonly proposal: Proposal;
  readonly target: Target;
  readonly thread: ChannelThreadRef;
  readonly workflow_id?: string;
}

export interface HumanDecisionEvent {
  readonly event_id: string;
  readonly proposal_id: string;
  readonly actor_id: string;
  readonly decision: "approve" | "dismiss";
  readonly received_at: string;
}

const humanDecisionEventSchema = z.object({
  event_id: z.string().min(1),
  proposal_id: z.string().min(1),
  actor_id: z.string().min(1),
  decision: z.enum(["approve", "dismiss"]),
  received_at: z.string().min(1),
});

export interface WorkflowStepLike {
  do<T>(name: string, callback: () => Promise<T>): Promise<T>;
  waitForEvent(
    name: string,
    options: { readonly type: string; readonly timeout?: string | number },
  ): Promise<{ readonly payload: unknown }>;
}

export interface IncidentSessionClient {
  attachProposal(proposal: Proposal, workflowId: string): Promise<void>;
  recordDecision(decision: HumanDecisionEvent): Promise<void>;
  complete(input: {
    readonly status: "remediated" | "dismissed" | "open" | "resolved";
    readonly event_id: string;
    readonly actor_id: string;
    readonly result_url?: string;
    readonly note?: string;
  }): Promise<void>;
}

export interface RemediationRunnerDeps {
  readonly channel: ChannelAdapter | null;
  readonly github: GitHubAppPort | null;
  readonly incidentSession: IncidentSessionClient;
  readonly isApproverAllowed: (
    tenantId: string,
    channelKind: ChannelKind,
    actorId: string,
  ) => Promise<boolean>;
}

export type RemediationWorkflowResult =
  | {
      readonly status: "remediated";
      readonly proposal_id: string;
      readonly action_kind: RemediationActionKind;
      readonly downgraded_to_issue: boolean;
      readonly github_number: number;
      readonly github_url: string;
    }
  | {
      readonly status: "dismissed";
      readonly proposal_id: string;
      readonly actor_id: string;
    }
  | {
      readonly status: "rejected";
      readonly proposal_id: string;
      readonly reason: string;
    }
  | {
      readonly status: "timed_out";
      readonly proposal_id: string;
    };

function buildIssueBody(
  proposal: Proposal,
  matchedProtectedPaths: readonly string[],
  actorId: string,
): string {
  const lines = [
    `## CloudWarden Remediation Proposal (\`${proposal.proposal_id}\`)`,
    "",
    `**Incident:** \`${proposal.incident_id}\``,
    `**Target:** \`${proposal.target_id}\``,
    `**Approved by:** \`${actorId}\``,
    "",
    "### Root Cause",
    proposal.root_cause,
    "",
    "### Estimated Impact",
    proposal.estimated_impact,
  ];
  if (matchedProtectedPaths.length > 0) {
    lines.push(
      "",
      "### Protected Path Downgrade (ADR 0001)",
      `This proposal touches protected path(s): ${matchedProtectedPaths.map((p) => `\`${p}\``).join(", ")}.`,
      "CloudWarden downgraded this action from a Draft PR to a GitHub Issue.",
    );
  }
  if (proposal.file_changes.length > 0) {
    lines.push("", "### Suggested Changes");
    for (const change of proposal.file_changes) {
      lines.push(`- \`${change.path}\`: ${change.summary}`);
      if (change.diff) {
        lines.push("", "```diff", change.diff, "```");
      }
    }
  }
  return lines.join("\n");
}

function extractPrFiles(
  proposal: Proposal,
): readonly { readonly path: string; readonly content: string }[] {
  return proposal.file_changes
    .filter((change): change is typeof change & { readonly diff: string } =>
      typeof change.diff === "string" && change.diff.length > 0,
    )
    .map((change) => ({ path: change.path, content: change.diff }));
}

function buildHeadBranch(proposalId: string): string {
  const safe = proposalId.replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 32);
  return `cloudwarden/${safe || "proposal"}`;
}

async function executeGitHubWrite(
  params: RemediationWorkflowParams,
  github: GitHubAppPort,
  actorId: string,
): Promise<{
  readonly action_kind: RemediationActionKind;
  readonly downgraded_to_issue: boolean;
  readonly result: GitHubWriteResult;
}> {
  const changedPaths = params.proposal.file_changes.map((c) => c.path);
  const policy = resolveRemediationAction(
    changedPaths,
    params.target.config.protected_paths,
  );
  const prFiles = extractPrFiles(params.proposal);
  const mustUseIssue = policy.action_kind === "issue" || prFiles.length === 0;
  const body = buildIssueBody(
    params.proposal,
    policy.matched_protected_paths,
    actorId,
  );

  if (mustUseIssue) {
    const result = await github.createIssue({
      repo: params.target.registry.github_repo,
      title: params.proposal.title,
      body,
      labels: ["cloudwarden"],
    });
    return {
      action_kind: "issue",
      downgraded_to_issue: policy.matched_protected_paths.length > 0,
      result,
    };
  }

  const result = await github.createDraftPr({
    repo: params.target.registry.github_repo,
    base_branch: params.target.registry.default_branch,
    head_branch: buildHeadBranch(params.proposal.proposal_id),
    title: params.proposal.title,
    body,
    files: prFiles,
  });
  return {
    action_kind: "draft_pr",
    downgraded_to_issue: false,
    result,
  };
}

async function handleTimeout(
  params: RemediationWorkflowParams,
  step: WorkflowStepLike,
  deps: RemediationRunnerDeps,
): Promise<RemediationWorkflowResult> {
  await step.do("handle-approval-timeout", async () => {
    await deps.incidentSession.complete({
      status: "open",
      event_id: `timeout:${params.proposal.proposal_id}`,
      actor_id: "cloudwarden",
      note: "Approval window expired without a human decision.",
    });
    if (deps.channel) {
      await deps.channel.postMessage(
        params.thread,
        `Proposal ${params.proposal.proposal_id} expired after ${APPROVAL_TIMEOUT} without approval. No GitHub changes were made.`,
      );
    }
  });
  return { status: "timed_out", proposal_id: params.proposal.proposal_id };
}

async function handleRejection(
  params: RemediationWorkflowParams,
  step: WorkflowStepLike,
  deps: RemediationRunnerDeps,
  reason: string,
): Promise<RemediationWorkflowResult> {
  await step.do("reset-incident-after-rejection", async () => {
    await deps.incidentSession.complete({
      status: "open",
      event_id: `rejected:${params.proposal.proposal_id}:${reason}`,
      actor_id: "cloudwarden",
      note: `Proposal decision rejected (${reason}); reopened incident.`,
    });
  });
  await step.do("notify-rejected-decision", async () => {
    if (deps.channel) {
      await deps.channel.postMessage(
        params.thread,
        `Rejected decision for proposal ${params.proposal.proposal_id}: ${reason}. No GitHub changes were made.`,
      );
    }
  });
  return {
    status: "rejected",
    proposal_id: params.proposal.proposal_id,
    reason,
  };
}

async function handleDismissal(
  params: RemediationWorkflowParams,
  decision: HumanDecisionEvent,
  step: WorkflowStepLike,
  deps: RemediationRunnerDeps,
): Promise<RemediationWorkflowResult> {
  await step.do("record-dismissal", async () => {
    await deps.incidentSession.recordDecision(decision);
    await deps.incidentSession.complete({
      status: "dismissed",
      event_id: `complete:${decision.event_id}`,
      actor_id: decision.actor_id,
      note: "Proposal dismissed by allowlisted approver.",
    });
    if (deps.channel) {
      await deps.channel.postMessage(
        params.thread,
        `Proposal ${params.proposal.proposal_id} dismissed by ${decision.actor_id}.`,
      );
    }
  });
  return {
    status: "dismissed",
    proposal_id: params.proposal.proposal_id,
    actor_id: decision.actor_id,
  };
}

async function waitForHumanDecision(
  step: WorkflowStepLike,
): Promise<
  | { readonly ok: true; readonly decision: HumanDecisionEvent }
  | { readonly ok: false; readonly kind: "timed_out" | "invalid_payload" }
> {
  try {
    const received = await step.waitForEvent("await-human-decision", {
      type: HUMAN_DECISION_EVENT_TYPE,
      timeout: APPROVAL_TIMEOUT,
    });
    const parsed = humanDecisionEventSchema.safeParse(received.payload);
    if (!parsed.success) {
      return { ok: false, kind: "invalid_payload" };
    }
    return { ok: true, decision: parsed.data };
  } catch {
    return { ok: false, kind: "timed_out" };
  }
}

async function runApprovedRemediation(
  params: RemediationWorkflowParams,
  decision: HumanDecisionEvent,
  step: WorkflowStepLike,
  deps: RemediationRunnerDeps,
): Promise<RemediationWorkflowResult> {
  if (!deps.github) {
    return handleRejection(params, step, deps, "github_app_not_configured");
  }
  const github = deps.github;

  await step.do("record-approved-decision", async () => {
    await deps.incidentSession.recordDecision(decision);
  });

  const writeOutcome = await step.do("execute-github-write", async () =>
    executeGitHubWrite(params, github, decision.actor_id),
  );

  await step.do("complete-incident-session", async () => {
    await deps.incidentSession.complete({
      status: "remediated",
      event_id: `complete:${decision.event_id}`,
      actor_id: decision.actor_id,
      result_url: writeOutcome.result.url,
    });
  });

  await step.do("notify-channel-result", async () => {
    if (!deps.channel) {
      return;
    }
    const label =
      writeOutcome.action_kind === "issue" ? "GitHub Issue" : "GitHub Draft PR";
    await deps.channel.postMessage(
      params.thread,
      `Approved by ${decision.actor_id}. Opened ${label} #${writeOutcome.result.number}: ${writeOutcome.result.url}`,
    );
  });

  return {
    status: "remediated",
    proposal_id: params.proposal.proposal_id,
    action_kind: writeOutcome.action_kind,
    downgraded_to_issue: writeOutcome.downgraded_to_issue,
    github_number: writeOutcome.result.number,
    github_url: writeOutcome.result.url,
  };
}

/**
 * Durable two-step HITL remediation runner (ADR 0001):
 * 1. Post Proposal to active Channel thread and attach to IncidentSession DO.
 * 2. Wait durably for an explicit human decision via step.waitForEvent.
 * 3. Re-verify approver allowlist + Protected Paths before executing GitHub write.
 */
export async function executeRemediationWorkflow(
  params: RemediationWorkflowParams,
  step: WorkflowStepLike,
  deps: RemediationRunnerDeps,
): Promise<RemediationWorkflowResult> {
  const workflowId = params.workflow_id ?? params.proposal.proposal_id;

  await step.do("post-proposal-and-attach", async () => {
    await deps.incidentSession.attachProposal(params.proposal, workflowId);
    if (deps.channel) {
      await deps.channel.postProposal(params.proposal, params.thread);
    }
  });

  const waited = await waitForHumanDecision(step);
  if (!waited.ok) {
    return waited.kind === "timed_out"
      ? handleTimeout(params, step, deps)
      : handleRejection(params, step, deps, "invalid_decision_payload");
  }

  const decision = waited.decision;
  const verification = await step.do("verify-human-decision", async () => {
    if (decision.proposal_id !== params.proposal.proposal_id) {
      return { ok: false as const, reason: "proposal_id_mismatch" };
    }
    const allowed = await deps.isApproverAllowed(
      params.tenant_id,
      params.thread.channel_kind,
      decision.actor_id,
    );
    return allowed
      ? { ok: true as const }
      : { ok: false as const, reason: "approver_not_allowed" };
  });

  if (!verification.ok) {
    return handleRejection(params, step, deps, verification.reason);
  }
  if (decision.decision === "dismiss") {
    return handleDismissal(params, decision, step, deps);
  }
  return runApprovedRemediation(params, decision, step, deps);
}
