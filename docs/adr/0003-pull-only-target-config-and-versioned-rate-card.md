# 0003 — Pull-only Target Config and versioned Rate Card

Status: accepted (amended for multi-tenant D1 storage by [ADR 0005](0005-multi-tenant-oauth-and-lite-onboarding-ui.md))

Target-specific policies (`cloudwarden.json`, covering budgets, optional custom Analytics Engine dataset mappings, and `protected_paths`) live in each Target's own repository and are pulled by CloudWarden from the default branch (`main`) with TTL caching, strict schema validation, and fail-safe fallback to the last valid snapshot. Cost estimation uses a versioned Rate Card maintained in CloudWarden's repository rather than a live billing API.

## Considered Options

- **CI push from Target repos (or supporting both pull and push):** Rejected to avoid adding extra CI workflows and webhook secrets to every monitored repo and to keep v1 to a single synchronization mechanism, since CloudWarden already holds GitHub read access for commit correlation and PR drafting.
- **Live Cloudflare pricing API:** Unavailable for Developer Platform usage units (Workers requests/CPU, D1 rows read/written, Vectorize dimensions, Workers AI neurons); Cloudflare's `available_rate_plans` endpoint covers zone-level CDN subscriptions only.

## Consequences

- Target repos never store credentials or Cloudflare account tokens; CloudWarden keeps a minimal internal registry mapping each `target_id` to its GitHub repository and Cloudflare account ID.
- Malformed updates to `cloudwarden.json` never blind monitoring — CloudWarden continues using the last known good config and emits a warning.
- All USD figures are explicitly reported as rate-card estimates (tagged with `pricing_as_of` and source URLs) alongside raw quota percentages, with optional per-Target rate overrides.
- Telemetry v1 requires Cloudflare GraphQL Analytics and Analytics Engine SQL (for custom datasets such as `cardex_usage`); beta Workers Observability/Issues endpoints plug in as an optional collector adapter.
