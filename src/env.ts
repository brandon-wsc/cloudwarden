export interface Env {
  readonly INCIDENT_SESSION: DurableObjectNamespace;
  readonly REMEDIATION_WORKFLOW: Workflow;

  /** JSON array of TargetRegistryEntry (keeps account IDs out of public git). */
  readonly TARGETS_REGISTRY_JSON?: string;

  /** Slack Channel Adapter secrets (ADR 0002). */
  readonly SLACK_SIGNING_SECRET?: string;
  readonly SLACK_BOT_TOKEN?: string;
  readonly SLACK_DEFAULT_CHANNEL_ID?: string;
  readonly ALLOWED_APPROVER_IDS?: string;

  /** Cloudflare Access fail-closed guard for /mcp (ADR 0002). */
  readonly CF_ACCESS_TEAM_DOMAIN?: string;
  readonly CF_ACCESS_AUD?: string;

  /** Read-only Cloudflare telemetry token (ADR 0001 & 0003). */
  readonly CLOUDFLARE_API_TOKEN?: string;

  /** GitHub App credentials (ADR 0001). */
  readonly GITHUB_APP_ID?: string;
  readonly GITHUB_APP_PRIVATE_KEY?: string;
  readonly GITHUB_INSTALLATION_ID?: string;

  /** Cloudflare AI Gateway & self-budget circuit breaker (ADR 0004). */
  readonly AI_GATEWAY_URL?: string;
  readonly AI_GATEWAY_TOKEN?: string;
  readonly AI_DAILY_BUDGET_USD?: string;
}
