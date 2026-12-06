#!/usr/bin/env bash
set -euo pipefail

# Fails a PR if contract-bearing paths change without an accompanying docs/adr/
# or CONTEXT.md update, unless the PR carries the "contract-exempt" label.

BASE_REF="${1:-origin/main}"
HEAD_REF="${2:-HEAD}"
PR_LABELS="${PR_LABELS:-}"

if printf '%s\n' "$PR_LABELS" | tr ',' '\n' | sed 's/^ *//;s/ *$//' | grep -qx 'contract-exempt'; then
  echo "contract-drift: bypassed via 'contract-exempt' label."
  exit 0
fi

CHANGED_FILES="$(git diff --name-only "$BASE_REF"..."$HEAD_REF")"

if [ -z "$CHANGED_FILES" ]; then
  echo "contract-drift: no changed files between $BASE_REF and $HEAD_REF."
  exit 0
fi

CONTRACT_REGEX='^(pricing/|src/domain/target-config\.ts$|src/ports/|src/channels/types\.ts$|src/mcp/)'
CONTRACT_HITS="$(printf '%s\n' "$CHANGED_FILES" | grep -E "$CONTRACT_REGEX" || true)"

if [ -z "$CONTRACT_HITS" ]; then
  echo "contract-drift: no contract paths modified."
  exit 0
fi

DOC_HITS="$(printf '%s\n' "$CHANGED_FILES" | grep -E '^(docs/adr/|CONTEXT\.md$)' || true)"

if [ -n "$DOC_HITS" ]; then
  echo "contract-drift: contract changes accompanied by ADR/glossary update."
  exit 0
fi

echo "::error::Contract paths changed without an accompanying docs/adr/ or CONTEXT.md update:"
printf '%s\n' "$CONTRACT_HITS"
echo "Update docs/adr/ (or CONTEXT.md) to record the contract change, or apply the 'contract-exempt' label for non-breaking internal changes."
exit 1
