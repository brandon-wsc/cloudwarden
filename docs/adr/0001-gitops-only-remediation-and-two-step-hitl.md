# 0001 — GitOps-only remediation and two-step human approval

Status: accepted

CloudWarden never mutates live cloud infrastructure directly and never writes to a Target's repository without explicit operator approval. When an Incident warrants a change, CloudWarden first posts a structured Proposal in the active Channel thread and suspends execution until an allowlisted approver explicitly approves; only then does it create a GitHub Issue or Draft PR using a scoped GitHub App installation token (`cloudwarden[bot]`).

## Considered Options

- **Direct Cloudflare API mutation (kill-switches / rate-limit edits):** Rejected because holding write-scoped Cloudflare account tokens widens blast radius and bypasses code review and CI.
- **Auto-opening Draft PRs on every Finding:** Rejected because noisy or premature findings would spam Target repositories and skip interactive refinement in the Incident thread.
- **Personal Access Token (PAT) for GitHub writes:** Rejected in favor of a GitHub App so permissions stay per-repository, tokens are short-lived, and bot-authored PRs remain visually distinct from human PRs.

## Consequences

- Every Proposal passes through durable wait/resume (Cloudflare Workflows `step.waitForEvent`) before any GitHub write occurs.
- If a root cause touches a Target's `protected_paths`, CloudWarden is restricted to opening a GitHub Issue with the suggested diff in the body rather than a Draft PR.
- Production deployments remain governed by the Target repository's own PR review, CI checks, and deploy pipeline.
