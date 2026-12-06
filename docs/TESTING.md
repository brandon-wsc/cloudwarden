# Testing Policy — CloudWarden

Testing and verification rules for CloudWarden. All contributors and coding agents follow these constraints.

## Core principles

1. **No blanket coverage floors** — Do not enforce a repo-wide percentage floor (e.g., 80%). Prefer complexity ceilings (ESLint modified complexity) and risk-focused tests on critical boundaries (`target-config`, `protected-paths`, `rate-card`, `SlackAdapter`, `/mcp` Access guard, and `RemediationWorkflow` HITL gating).
2. **Assert observable behavior** — Test structured outputs, domain invariants, HTTP status codes, and contract envelopes rather than private implementation details.
3. **Zero live external calls in CI** — Unit and integration tests in CI must never call live Cloudflare APIs, GitHub APIs, Slack APIs, or live LLMs. Inject typed port fakes (`src/ports/`) in tests.
4. **Live-Surface Evidence** — Any PR that modifies an HTTP endpoint (`/health`, `/webhooks/slack/*`, `/mcp`), Worker handler, Durable Object, or Workflow must include real execution output from a local run (or the repo's `verify-cloudwarden` self-harness once added) in the PR's `## Verification` section. Green unit tests alone are not sufficient proof.

## Security & boundary invariants that must always be tested

- **Protected paths downgrade** ([ADR 0001](adr/0001-gitops-only-remediation-and-two-step-hitl.md)): Proposals touching `protected_paths` downgrade to GitHub Issue and never open a Draft PR.
- **Slack webhook security** ([ADR 0002](adr/0002-chatops-channel-adapter-and-mcp-surface.md)): Invalid HMAC signature, stale timestamp (>5 min), duplicate retry, and non-allowlisted `ALLOWED_APPROVER_IDS` are rejected.
- **Fail-closed `/mcp`** ([ADR 0002](adr/0002-chatops-channel-adapter-and-mcp-surface.md)): Missing Access config (`503`) or invalid/missing Cloudflare Access JWT (`401`/`403`) fails closed.
- **Pull-only Target Config fallback** ([ADR 0003](adr/0003-pull-only-target-config-and-versioned-rate-card.md)): Malformed `cloudwarden.json` falls back to last valid snapshot without blinding monitoring.
- **AI Gateway circuit breaker** ([ADR 0004](adr/0004-deterministic-detection-and-ai-gateway-circuit-breaker.md)): Scheduled checks make zero LLM calls; hitting the daily USD cap degrades to deterministic Channel alerts.
