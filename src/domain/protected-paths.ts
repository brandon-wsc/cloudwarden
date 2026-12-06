import type { RemediationActionKind } from "./types.js";

function normalizePath(input: string): string {
  const parts = input.replaceAll("\\", "/").split("/");
  const resolved: string[] = [];
  for (const part of parts) {
    if (!part || part === ".") {
      continue;
    }
    if (part === "..") {
      resolved.pop();
    } else {
      resolved.push(part);
    }
  }
  return resolved.join("/");
}

function escapeRegexChar(ch: string): string {
  return /[.+^${}()|[\]\\]/.test(ch) ? `\\${ch}` : ch;
}

function globDoubleStarToken(
  normalized: string,
  index: number,
): { readonly fragment: string; readonly step: number } {
  const hasSlash = normalized[index + 2] === "/";
  return { fragment: hasSlash ? "(?:.*/)?" : ".*", step: hasSlash ? 3 : 2 };
}

function globTokenToRegex(
  normalized: string,
  index: number,
): { readonly fragment: string; readonly step: number } {
  const ch = normalized[index]!;
  if (ch === "*" && normalized[index + 1] === "*") {
    return globDoubleStarToken(normalized, index);
  }
  if (ch === "*") {
    return { fragment: "[^/]*", step: 1 };
  }
  if (ch === "?") {
    return { fragment: "[^/]", step: 1 };
  }
  return { fragment: escapeRegexChar(ch), step: 1 };
}

function globToRegExp(pattern: string): RegExp {
  const normalized = normalizePath(pattern);
  let regex = "^";
  let i = 0;
  while (i < normalized.length) {
    const token = globTokenToRegex(normalized, i);
    regex += token.fragment;
    i += token.step;
  }
  return new RegExp(`${regex}$`);
}

export function isPathProtected(
  filePath: string,
  protectedPaths: readonly string[],
): boolean {
  const normalized = normalizePath(filePath);
  return protectedPaths.some((pattern) => globToRegExp(pattern).test(normalized));
}

export interface RemediationActionDecision {
  readonly action_kind: RemediationActionKind;
  readonly matched_protected_paths: readonly string[];
}

/**
 * Enforces ADR 0001 Hard Boundary #3:
 * Any Proposal touching a Target's protected_paths downgrades to a GitHub Issue
 * and is never allowed to open a Draft PR.
 */
export function resolveRemediationAction(
  changedPaths: readonly string[],
  protectedPaths: readonly string[],
): RemediationActionDecision {
  const matched = changedPaths.filter((path) =>
    isPathProtected(path, protectedPaths),
  );
  return {
    action_kind: matched.length > 0 ? "issue" : "draft_pr",
    matched_protected_paths: matched,
  };
}
