import type { TargetConfig } from "./target-config.js";

export type PlanTier = "free" | "paid";

export type SignalKind =
  | "cost_budget"
  | "quota_runway"
  | "error_rate"
  | "latency"
  | "cron_failure"
  | "custom_metric";

export type FindingSeverity = "info" | "warning" | "critical";

export type IncidentStatus =
  | "open"
  | "awaiting_approval"
  | "remediated"
  | "dismissed"
  | "resolved";

export type RemediationActionKind = "draft_pr" | "issue";

export type ChannelKind =
  | "slack"
  | "google_chat"
  | "telegram"
  | "whatsapp"
  | (string & {});

export type ConnectionProvider =
  | "github"
  | "slack"
  | "google_chat"
  | "telegram"
  | "cloudflare";

export type DedupKey = `${string}:${string}:${SignalKind}:${string}`;

export interface Tenant {
  readonly tenant_id: string;
  readonly slug: string;
  readonly display_name: string;
  readonly owner_github_user_id: string;
  readonly owner_github_login: string;
  readonly ai_daily_budget_usd: number;
  readonly session_version: number;
  readonly created_at: string;
  readonly updated_at: string;
}

export interface ChannelThreadRef {
  readonly channel_kind: ChannelKind;
  readonly channel_id: string;
  readonly thread_id: string;
}

export interface TargetRegistryEntry {
  readonly target_id: string;
  readonly github_repo: string;
  readonly default_branch: string;
  readonly cloudflare_account_id: string;
}

export interface Target {
  readonly registry: TargetRegistryEntry;
  readonly config: TargetConfig;
}

export interface CostEstimateSummary {
  readonly estimated_usd: number;
  readonly quota_percent: number | null;
  readonly pricing_as_of: string;
  readonly is_estimate: true;
}

export interface Finding {
  readonly finding_id: string;
  readonly target_id: string;
  readonly signal_kind: SignalKind;
  readonly resource: string;
  readonly dedup_key: DedupKey;
  readonly severity: FindingSeverity;
  readonly title: string;
  readonly summary: string;
  readonly evidence: Readonly<Record<string, string | number | boolean>>;
  readonly cost_estimate?: CostEstimateSummary;
  readonly detected_at: string;
}

export interface Incident {
  readonly incident_id: string;
  readonly target_id: string;
  readonly dedup_key: DedupKey;
  readonly status: IncidentStatus;
  readonly thread: ChannelThreadRef;
  readonly finding_ids: readonly string[];
  readonly opened_at: string;
  readonly updated_at: string;
}

export interface ProposedFileChange {
  readonly path: string;
  readonly summary: string;
  readonly diff?: string;
}

export interface Proposal {
  readonly proposal_id: string;
  readonly incident_id: string;
  readonly target_id: string;
  readonly action_kind: RemediationActionKind;
  readonly matched_protected_paths: readonly string[];
  readonly title: string;
  readonly root_cause: string;
  readonly estimated_impact: string;
  readonly file_changes: readonly ProposedFileChange[];
  readonly created_at: string;
}

export function buildDedupKey(
  tenantId: string,
  targetId: string,
  signalKind: SignalKind,
  resource: string,
): DedupKey {
  return `${tenantId}:${targetId}:${signalKind}:${resource}`;
}
