export interface Env {
  readonly INCIDENT_SESSION: DurableObjectNamespace;
  readonly REMEDIATION_WORKFLOW: Workflow;

  /** Cloudflare D1 database for multi-tenant storage (ADR 0005). */
  readonly DB?: D1Database;

  /** Base64-encoded 32-byte AES-256-GCM master key for tenant_connections (ADR 0005). */
  readonly ENCRYPTION_MASTER_KEY?: string;

  /** HMAC-SHA256 secret (>= 32 chars) for signed HttpOnly Lite UI session cookies (ADR 0005). */
  readonly SESSION_SIGNING_SECRET?: string;

  /** Public origin of this CloudWarden deployment (e.g. https://cloudwarden.example.com). */
  readonly APP_BASE_URL?: string;

  /** GitHub OAuth & App onboarding config (ADR 0005). */
  readonly GITHUB_OAUTH_CLIENT_ID?: string;
  readonly GITHUB_OAUTH_CLIENT_SECRET?: string;
  readonly GITHUB_APP_SLUG?: string;

  /** Slack OAuth ("Add to Slack") config (ADR 0005). */
  readonly SLACK_CLIENT_ID?: string;
  readonly SLACK_CLIENT_SECRET?: string;

  /** Telegram one-click /start <nonce> bot config (ADR 0005). */
  readonly TELEGRAM_BOT_USERNAME?: string;
  readonly TELEGRAM_BOT_TOKEN?: string;

  /** JSON array of TargetRegistryEntry (single-tenant fallback; keeps account IDs out of public git). */
  readonly TARGETS_REGISTRY_JSON?: string;

  /** Slack Channel Adapter secrets (ADR 0002). */
  readonly SLACK_SIGNING_SECRET?: string;
  readonly SLACK_BOT_TOKEN?: string;
  readonly SLACK_DEFAULT_CHANNEL_ID?: string;
  readonly ALLOWED_APPROVER_IDS?: string;

  /** Cloudflare Access fail-closed guard for /mcp (ADR 0002). */
  readonly CF_ACCESS_TEAM_DOMAIN?: string;
  readonly CF_ACCESS_AUD?: string;

  /** Read-only Cloudflare telemetry token (single-tenant fallback; ADR 0001 & 0003). */
  readonly CLOUDFLARE_API_TOKEN?: string;

  /** GitHub App credentials (ADR 0001). */
  readonly GITHUB_APP_ID?: string;
  readonly GITHUB_APP_PRIVATE_KEY?: string;
  readonly GITHUB_INSTALLATION_ID?: string;

  /** Cloudflare AI Gateway & self-budget circuit breaker (ADR 0004 & 0005). */
  readonly AI_GATEWAY_URL?: string;
  readonly AI_GATEWAY_TOKEN?: string;
  readonly AI_DAILY_BUDGET_USD?: string;
}
