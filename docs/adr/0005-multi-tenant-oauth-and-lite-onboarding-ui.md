# 0005 — Multi-tenant OAuth onboarding, Lite Web UI, and MCP OAuth 2.1

Status: accepted
Amends: [ADR 0002](0002-chatops-channel-adapter-and-mcp-surface.md), [ADR 0003](0003-pull-only-target-config-and-versioned-rate-card.md), [ADR 0004](0004-deterministic-detection-and-ai-gateway-circuit-breaker.md)

CloudWarden operates as a multi-tenant hosted control plane with a **Lite Web UI** dedicated solely to Tenant onboarding and connection settings. Incident investigation, interactive Q&A, and Proposal approval remain exclusively in ChatOps Channels (Slack, Google Chat, Telegram) and stateless `/mcp` — CloudWarden still ships without a custom web chat UI.

## Considered Options

- **Self-hosted single-tenant only (manual `wrangler secret put`):** Rejected as the primary distribution model because requiring every adopter to fork the repo, register four external apps, and manage raw secrets manually creates prohibitive onboarding friction. Self-hosted mode remains supported via environment fallbacks, but OAuth-first multi-tenancy is the primary design.
- **Full-featured Web Dashboard + Web Chat UI:** Rejected because duplicating ChatOps threads and mobile notifications in a custom web app adds frontend complexity without improving SRE/FinOps workflows.
- **Public Cloudflare OAuth for telemetry access:** Unavailable to non-partner apps; replaced by a pre-filled read-only Cloudflare API Token deep-link so Tenants create a least-privilege token in one click and paste it once into the Lite UI.

## Consequences

- **Tenant isolation & D1 storage (amends ADR 0003):** CloudWarden stores `tenants`, `tenant_connections` (OAuth tokens, GitHub App installation IDs, and read-only Cloudflare API tokens encrypted at rest with AES-GCM via a Worker KMS/master key), and `tenant_targets` in Cloudflare D1, superseding single-tenant `TARGETS_REGISTRY_JSON` for hosted deployments. Target repos still hold `cloudwarden.json` with zero secrets.
- **OAuth & one-click onboarding flows (amends ADR 0002):**
  - **GitHub:** Standard GitHub App OAuth + installation flow (authenticates the operator and scopes repository access).
  - **Channels:** Slack OAuth ("Add to Slack"), Google Chat App authorization, and Telegram one-click `/start <nonce>` binding — all normalized behind the existing `ChannelAdapter` and `ChannelRegistry`.
  - **Cloudflare:** Pre-filled read-only API Token template deep-link; CloudWarden verifies read-only scope before saving encrypted in D1.
- **MCP OAuth 2.1 (amends ADR 0002):** `/mcp` adopts OAuth 2.1 so external coding agents (Antigravity, Claude Code, Cursor) authenticate per Tenant with zero manual JWT plumbing. Cloudflare Access remains an optional fail-closed guard for single-tenant self-hosted deployments.
- **Per-Tenant boundaries (amends ADR 0002 & ADR 0004):**
  - Incident deduplication keys include `tenant_id`: `(tenant_id, target_id, signal_kind, resource)`.
  - Approver allowlists (`ALLOWED_APPROVER_IDS`) are configured per Tenant in D1 rather than a single global environment variable.
  - AI Gateway daily USD caps are enforced **per Tenant** alongside a platform-wide ceiling to prevent noisy-neighbor budget exhaustion.
