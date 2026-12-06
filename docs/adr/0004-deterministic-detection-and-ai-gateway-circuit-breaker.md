# 0004 — Deterministic detection first and AI Gateway self-budget circuit breaker

Status: accepted (amended for per-Tenant budget caps by [ADR 0005](0005-multi-tenant-oauth-and-lite-onboarding-ui.md))

Scheduled anomaly and budget checks run purely in deterministic TypeScript with zero LLM calls. Frontier LLM reasoning is invoked only when a Finding triggers triage or an operator engages in an Incident thread, routed through Cloudflare AI Gateway with hard per-incident tool-loop limits and a daily USD budget cap.

## Considered Options

- **LLM-driven scheduled checks:** Rejected because running models on every cron tick wastes tokens on healthy periods and makes detection non-deterministic.
- **Workers AI exclusively for triage and PR drafting:** Rejected because complex root-cause correlation and reliable code diff generation benefit from frontier models; Workers AI remains available for lightweight classification if needed.

## Consequences

- Normal healthy operation incurs zero LLM spend.
- If the daily AI Gateway spend cap is reached, CloudWarden trips its circuit breaker and degrades gracefully to posting deterministic Findings in the Channel without calling an LLM.
- Every Incident triage and chat turn enforces a strict tool-call ceiling (e.g., 8 rounds) to prevent runaway loops.
