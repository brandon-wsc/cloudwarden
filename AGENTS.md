# Agent brief — CloudWarden

Short map for coding agents. Prefer these sources over inventing parallel docs or shapes. Do not copy these rules into `.cursor/rules` or `CLAUDE.md`.

## What this is

Cloudflare-native FinOps and AIOps control plane (TypeScript on Cloudflare Workers, Durable Objects, and Workflows). CloudWarden monitors configured Cloudflare targets via deterministic telemetry checks, investigates anomalies through a ChatOps thread and stateless `/mcp` surface, and proposes GitOps remediations gated on human approval.

## Single sources of truth

| Concern | Authority | Notes |
|---------|-----------|-------|
| Domain glossary | [`CONTEXT.md`](CONTEXT.md) | Terms only — no implementation |
| Locked decisions (ADR) | [`docs/adr/`](docs/adr/) | Prefer ADR over chat memory |
| Test policy | [`docs/TESTING.md`](docs/TESTING.md) | Risk-based gates; zero live calls in CI; Live-Surface Evidence |
| Rate card | [`pricing/`](pricing/cloudflare.json) | Versioned published unit prices + `pricing_as_of` ([ADR 0003](docs/adr/0003-pull-only-target-config-and-versioned-rate-card.md)) |

## Hard boundaries

1. **GitOps-only remediation** — CloudWarden never mutates Cloudflare production resources directly. Approved actions stop at creating a GitHub Issue or Draft PR via a GitHub App installation token ([ADR 0001](docs/adr/0001-gitops-only-remediation-and-two-step-hitl.md)).
2. **Two-step human approval** — Proposals are posted to the active Channel thread first and wait for an explicit approval from an allowlisted approver before any GitHub write executes ([ADR 0001](docs/adr/0001-gitops-only-remediation-and-two-step-hitl.md)).
3. **Protected paths downgrade to Issue** — Changes touching a Target's `protected_paths` may never be opened as a Draft PR; CloudWarden may only open a GitHub Issue with the rationale and suggested diff ([ADR 0001](docs/adr/0001-gitops-only-remediation-and-two-step-hitl.md)).
4. **No secrets in Target Config** — Target repos hold `cloudwarden.json` (budgets, telemetry mapping, protected paths) only; credentials and account tokens live exclusively in CloudWarden's runtime secrets or AES-GCM encrypted D1 `tenant_connections` ([ADR 0003](docs/adr/0003-pull-only-target-config-and-versioned-rate-card.md), [ADR 0005](docs/adr/0005-multi-tenant-oauth-and-lite-onboarding-ui.md)).
5. **Deterministic detection + self-budget circuit breaker** — Scheduled checks never invoke an LLM. LLM calls run through Cloudflare AI Gateway under hard per-incident tool-loop and per-Tenant + global daily USD caps, degrading to deterministic Finding notifications when exhausted ([ADR 0004](docs/adr/0004-deterministic-detection-and-ai-gateway-circuit-breaker.md), [ADR 0005](docs/adr/0005-multi-tenant-oauth-and-lite-onboarding-ui.md)).
6. **Verified ChatOps & MCP boundaries** — Channel webhooks verify cryptographic signatures, reject replays, deduplicate retries, and enforce per-Tenant approver allowlists; `/mcp` authenticates fail-closed via OAuth 2.1 (or Cloudflare Access in self-hosted mode), and the Lite Web UI is strictly limited to onboarding and settings ([ADR 0002](docs/adr/0002-chatops-channel-adapter-and-mcp-surface.md), [ADR 0005](docs/adr/0005-multi-tenant-oauth-and-lite-onboarding-ui.md)).

## Branching & PRs

- Integration branch: `main` (on-demand `release/vX.Y`; hotfixes cherry-picked back to `main`).
- Squash merge PRs; ASCII-only Conventional Commit PR titles (`type(scope): summary`, <=72 chars).
- Run `/bstack-open-pr` (includes `/bstack-code-review` `HEAD` stamp). Never auto-merge.
- Package manager is `pnpm`. `.npmrc` sets `minimum-release-age=10080` (7-day cooldown) — never weaken `.npmrc` or install unpinned ranges.

## Quick commands

```bash
pnpm install --frozen-lockfile
pnpm typecheck
pnpm lint
pnpm test
pnpm dev
```
