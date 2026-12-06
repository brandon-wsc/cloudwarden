import { z } from "zod";
import { resolveRemediationAction } from "../domain/protected-paths.js";
import type { Finding, Proposal, Target } from "../domain/types.js";
import type { AiGatewayPort } from "../ports/ai-gateway.js";

const DEFAULT_TRIAGE_MAX_TOOL_ROUNDS = 4;

const triageProposalPayloadSchema = z.object({
  title: z.string().min(1).max(160),
  root_cause: z.string().min(1),
  estimated_impact: z.string().min(1),
  file_changes: z
    .array(
      z.object({
        path: z.string().min(1),
        summary: z.string().min(1),
        diff: z.string().optional(),
      }),
    )
    .default([]),
});

export interface TriageInput {
  readonly incidentId: string;
  readonly target: Target;
  readonly finding: Finding;
  readonly aiGateway: AiGatewayPort | null;
  readonly maxToolRounds?: number;
  readonly nowIso?: () => string;
  readonly proposalId?: string;
}

export interface TriageResult {
  readonly mode: "ai_triage" | "deterministic_fallback";
  readonly summary: string;
  readonly proposal?: Proposal;
  readonly fallback_reason?: string;
  readonly estimated_cost_usd: number;
  readonly tool_rounds_used: number;
}

function buildDeterministicSummary(finding: Finding, target: Target): string {
  return [
    `[${finding.severity.toUpperCase()}] Deterministic Finding for ${target.registry.target_id}: ${finding.title}`,
    finding.summary,
    "AI triage was skipped; review telemetry evidence and respond in this thread.",
  ].join("\n");
}

function extractJsonBlock(content: string): unknown {
  const fenced = /```json\s*([\s\S]*?)```/i.exec(content);
  const candidate = fenced?.[1]?.trim() ?? content.trim();
  try {
    return JSON.parse(candidate);
  } catch {
    return null;
  }
}

function buildProposalFromAiContent(
  content: string,
  input: TriageInput,
): Proposal | undefined {
  const raw = extractJsonBlock(content);
  const parsed = triageProposalPayloadSchema.safeParse(raw);
  if (!parsed.success) {
    return undefined;
  }

  const changedPaths = parsed.data.file_changes.map((change) => change.path);
  const decision = resolveRemediationAction(
    changedPaths,
    input.target.config.protected_paths,
  );
  const hasPrDiffs = parsed.data.file_changes.some(
    (change) => typeof change.diff === "string" && change.diff.length > 0,
  );
  const actionKind =
    decision.action_kind === "issue" || !hasPrDiffs ? "issue" : "draft_pr";
  const proposalId =
    input.proposalId ?? `prop_${crypto.randomUUID().replaceAll("-", "").slice(0, 12)}`;

  return {
    proposal_id: proposalId,
    incident_id: input.incidentId,
    target_id: input.target.registry.target_id,
    action_kind: actionKind,
    matched_protected_paths: decision.matched_protected_paths,
    title: parsed.data.title,
    root_cause: parsed.data.root_cause,
    estimated_impact: parsed.data.estimated_impact,
    file_changes: parsed.data.file_changes,
    created_at: (input.nowIso ?? (() => new Date().toISOString()))(),
  };
}

function buildTriageMessages(finding: Finding, target: Target) {
  return [
    {
      role: "system" as const,
      content:
        "You are CloudWarden AIOps/FinOps triage. Never propose direct Cloudflare production mutations. Return concise JSON with keys: title, root_cause, estimated_impact, file_changes ([{path, summary, diff?}]).",
    },
    {
      role: "user" as const,
      content: JSON.stringify({
        target_id: target.registry.target_id,
        github_repo: target.registry.github_repo,
        protected_paths: target.config.protected_paths,
        finding,
      }),
    },
  ];
}

function makeFallbackResult(
  input: TriageInput,
  fallbackReason: string,
): TriageResult {
  return {
    mode: "deterministic_fallback",
    summary: buildDeterministicSummary(input.finding, input.target),
    fallback_reason: fallbackReason,
    estimated_cost_usd: 0,
    tool_rounds_used: 0,
  };
}

async function runAiCompletion(
  aiGateway: AiGatewayPort,
  input: TriageInput,
): Promise<TriageResult> {
  const completion = await aiGateway.complete({
    incident_id: input.incidentId,
    messages: buildTriageMessages(input.finding, input.target),
    max_tool_rounds: input.maxToolRounds ?? DEFAULT_TRIAGE_MAX_TOOL_ROUNDS,
  });
  const proposal = buildProposalFromAiContent(completion.content, input);
  return {
    mode: "ai_triage",
    summary: completion.content,
    ...(proposal ? { proposal } : {}),
    estimated_cost_usd: completion.estimated_cost_usd,
    tool_rounds_used: completion.tool_rounds_used,
  };
}

/**
 * Runs bounded AI triage via Cloudflare AI Gateway and degrades cleanly to a
 * deterministic Finding summary whenever the budget cap is tripped or AI fails (ADR 0004).
 */
export async function triageFinding(input: TriageInput): Promise<TriageResult> {
  if (!input.aiGateway) {
    return makeFallbackResult(input, "ai_gateway_not_configured");
  }

  const budget = await input.aiGateway.getDailyBudgetStatus();
  if (budget.tripped) {
    return makeFallbackResult(input, "daily_budget_exhausted");
  }

  try {
    return await runAiCompletion(input.aiGateway, input);
  } catch (error) {
    return makeFallbackResult(
      input,
      error instanceof Error ? error.message : String(error),
    );
  }
}
