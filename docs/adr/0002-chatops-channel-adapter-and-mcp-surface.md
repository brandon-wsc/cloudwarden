# 0002 — ChatOps-first via Channel Adapter plus stateless MCP surface

Status: accepted (partially superseded by [ADR 0005](0005-multi-tenant-oauth-and-lite-onboarding-ui.md))

CloudWarden ships without a custom web chat UI. Operator alerts, interactive incident Q&A, and Proposal approvals happen in ChatOps (Slack in v1, extensible to WhatsApp or other transports via a thin Channel Adapter interface), while a stateless `/mcp` endpoint (protected fail-closed by Cloudflare Access) exposes the exact same typed tool layer to external coding agents.

## Considered Options

- **Custom Web Chat UI behind Cloudflare Access:** Rejected to avoid building and maintaining frontend auth, streaming, and mobile notification plumbing when SRE/FinOps workflows already live in Slack threads.
- **MCP-only (no self-hosted harness):** Rejected because MCP is passive; proactive anomaly detection, background triage, and multi-day approval waits require a self-hosted durable runtime.

## Consequences

- Each open Incident maps 1:1 to a `(target, signal_kind, resource)` dedup key, a Durable Object session, and a Channel thread; repeated Findings on the same scope append evidence to the existing thread instead of opening duplicates.
- Channel webhooks must verify cryptographic signatures, reject replays, deduplicate retries, acknowledge within platform timeouts (3 seconds for Slack), and enforce `ALLOWED_APPROVER_IDS`.
- Core investigation and workflow logic remains transport-agnostic so additional Channels can be added without modifying agent or tool code.
