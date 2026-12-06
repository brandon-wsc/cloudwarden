import {
  parseTargetConfig,
  type TargetConfig,
} from "../domain/target-config.js";
import type { TargetRegistryEntry } from "../domain/types.js";
import type { GitHubAppPort } from "../ports/github.js";

const DEFAULT_CONFIG_PATH = "cloudwarden.json";
const DEFAULT_CACHE_TTL_MS = 15 * 60 * 1000;

export interface LoadedTargetConfig {
  readonly config: TargetConfig;
  readonly source: "fresh" | "cached" | "fallback_last_good" | "fallback_default";
  readonly warning?: string;
}

interface CacheEntry {
  readonly config: TargetConfig;
  readonly fetchedAtMs: number;
}

function buildDefaultTargetConfig(targetId: string): TargetConfig {
  return {
    schema_version: 1,
    target_id: targetId,
    plan: "free",
    budgets: { warn_at_percent: 80, critical_at_percent: 95 },
    telemetry: {
      workers: [],
      d1_databases: [],
      vectorize_indexes: [],
      analytics_engine: [],
      crons: [],
    },
    protected_paths: [],
  };
}

function parseJsonSafe(raw: string): { ok: true; value: unknown } | { ok: false } {
  try {
    return { ok: true, value: JSON.parse(raw) };
  } catch {
    return { ok: false };
  }
}

/**
 * Pull-only Target Config loader with last-known-good fallback (ADR 0003).
 * Never mutates the target repository and rejects any secret-like keys in cloudwarden.json.
 */
export class PullOnlyTargetConfigLoader {
  readonly #cache = new Map<string, CacheEntry>();
  readonly #ttlMs: number;
  readonly #nowMs: () => number;

  constructor(
    ttlMs = DEFAULT_CACHE_TTL_MS,
    nowMs: () => number = () => Date.now(),
  ) {
    this.#ttlMs = ttlMs;
    this.#nowMs = nowMs;
  }

  #fallback(
    cacheKey: string,
    targetId: string,
    warning: string,
  ): LoadedTargetConfig {
    const cached = this.#cache.get(cacheKey);
    if (cached) {
      return {
        config: cached.config,
        source: "fallback_last_good",
        warning,
      };
    }
    return {
      config: buildDefaultTargetConfig(targetId),
      source: "fallback_default",
      warning,
    };
  }

  async load(
    tenantId: string,
    target: TargetRegistryEntry,
    github: GitHubAppPort | null,
  ): Promise<LoadedTargetConfig> {
    const cacheKey = `${tenantId}:${target.target_id}`;
    const existing = this.#cache.get(cacheKey);
    if (existing && this.#nowMs() - existing.fetchedAtMs < this.#ttlMs) {
      return { config: existing.config, source: "cached" };
    }
    if (!github) {
      return this.#fallback(
        cacheKey,
        target.target_id,
        "GitHub App not configured; using fallback Target Config.",
      );
    }
    return this.#fetchAndParse(cacheKey, target, github);
  }

  async #fetchAndParse(
    cacheKey: string,
    target: TargetRegistryEntry,
    github: GitHubAppPort,
  ): Promise<LoadedTargetConfig> {
    let file;
    try {
      file = await github.readFile(
        target.github_repo,
        DEFAULT_CONFIG_PATH,
        target.default_branch,
      );
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      return this.#fallback(
        cacheKey,
        target.target_id,
        `Failed to fetch ${DEFAULT_CONFIG_PATH}: ${msg}`,
      );
    }
    if (!file) {
      return this.#fallback(
        cacheKey,
        target.target_id,
        `${DEFAULT_CONFIG_PATH} not found in ${target.github_repo}@${target.default_branch}`,
      );
    }
    const json = parseJsonSafe(file.content);
    if (!json.ok) {
      return this.#fallback(
        cacheKey,
        target.target_id,
        `Invalid JSON in ${DEFAULT_CONFIG_PATH}`,
      );
    }
    const parsed = parseTargetConfig(json.value);
    if (!parsed.ok) {
      return this.#fallback(
        cacheKey,
        target.target_id,
        `Invalid ${DEFAULT_CONFIG_PATH}: ${parsed.errors.join("; ")}`,
      );
    }
    this.#cache.set(cacheKey, {
      config: parsed.config,
      fetchedAtMs: this.#nowMs(),
    });
    return { config: parsed.config, source: "fresh" };
  }
}
