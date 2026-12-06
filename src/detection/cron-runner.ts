import { CloudflareTelemetryAdapter } from "../adapters/cloudflare-telemetry.js";
import { GitHubAppClient } from "../adapters/github-app.js";
import { parseTargetsRegistry } from "../domain/target-config.js";
import type { Finding, Target, TargetRegistryEntry } from "../domain/types.js";
import type { Env } from "../env.js";
import type { CloudflareTelemetryPort, TimeWindow } from "../ports/cloudflare-telemetry.js";
import type { GitHubAppPort } from "../ports/github.js";
import type { TenantStore } from "../ports/tenant-store.js";
import { D1TenantStore } from "../storage/d1-tenant-store.js";
import { PullOnlyTargetConfigLoader } from "../telemetry/config-loader.js";
import { collectTargetTelemetry, evaluateTelemetry } from "./detector.js";

const DEFAULT_WINDOW_MINUTES = 15;

export interface TargetRunSummary {
  readonly tenant_id: string;
  readonly target_id: string;
  readonly findings: readonly Finding[];
  readonly config_source?: string;
  readonly warning?: string;
  readonly error?: string;
}

export interface ScheduledDetectionResult {
  readonly evaluated_targets: number;
  readonly total_findings: number;
  readonly results: readonly TargetRunSummary[];
}

export interface CronRunnerDeps {
  readonly store?: TenantStore;
  readonly configLoader?: PullOnlyTargetConfigLoader;
  readonly createTelemetryPort?: (apiToken: string) => CloudflareTelemetryPort;
  readonly createGitHubPort?: (
    installationId: string,
    env: Env,
  ) => GitHubAppPort | null;
  readonly onFindings?: (input: {
    readonly tenantId: string;
    readonly target: Target;
    readonly findings: readonly Finding[];
  }) => Promise<void>;
  readonly nowMs?: () => number;
}

function buildTimeWindow(nowMs: number): TimeWindow {
  const untilIso = new Date(nowMs).toISOString();
  const sinceIso = new Date(
    nowMs - DEFAULT_WINDOW_MINUTES * 60 * 1000,
  ).toISOString();
  return { sinceIso, untilIso };
}

function defaultCreateGitHubPort(
  installationId: string,
  env: Env,
): GitHubAppPort | null {
  if (!env.GITHUB_APP_ID || !env.GITHUB_APP_PRIVATE_KEY || !installationId) {
    return null;
  }
  return new GitHubAppClient({
    appId: env.GITHUB_APP_ID,
    privateKeyPem: env.GITHUB_APP_PRIVATE_KEY,
    installationId,
  });
}

async function notifyFindings(
  input: {
    readonly tenantId: string;
    readonly target: TargetRegistryEntry;
    readonly onFindings?: CronRunnerDeps["onFindings"];
  },
  config: Target["config"],
  findings: readonly Finding[],
): Promise<void> {
  if (findings.length > 0 && input.onFindings) {
    await input.onFindings({
      tenantId: input.tenantId,
      target: { registry: input.target, config },
      findings,
    });
  }
}

async function evaluateSingleTarget(input: {
  readonly tenantId: string;
  readonly target: TargetRegistryEntry;
  readonly cfToken: string | null;
  readonly github: GitHubAppPort | null;
  readonly configLoader: PullOnlyTargetConfigLoader;
  readonly createTelemetryPort: (token: string) => CloudflareTelemetryPort;
  readonly onFindings?: CronRunnerDeps["onFindings"];
  readonly window: TimeWindow;
}): Promise<TargetRunSummary> {
  if (!input.cfToken) {
    return {
      tenant_id: input.tenantId,
      target_id: input.target.target_id,
      findings: [],
      warning:
        "No read-only Cloudflare API token configured for this Target's Cloudflare account.",
    };
  }
  try {
    const loaded = await input.configLoader.load(
      input.tenantId,
      input.target,
      input.github,
    );
    const telemetry = input.createTelemetryPort(input.cfToken);
    const snapshot = await collectTargetTelemetry(
      telemetry,
      input.target.cloudflare_account_id,
      loaded.config,
      input.window,
    );
    const findings = evaluateTelemetry({
      tenantId: input.tenantId,
      target: input.target,
      config: loaded.config,
      snapshot,
      detectedAtIso: input.window.untilIso,
    });
    await notifyFindings(input, loaded.config, findings);
    return {
      tenant_id: input.tenantId,
      target_id: input.target.target_id,
      findings,
      config_source: loaded.source,
      ...(loaded.warning ? { warning: loaded.warning } : {}),
    };
  } catch (error) {
    return {
      tenant_id: input.tenantId,
      target_id: input.target.target_id,
      findings: [],
      error: error instanceof Error ? error.message : String(error),
    };
  }
}

async function resolveTenantGitHubPort(
  store: TenantStore,
  tenantId: string,
  env: Env,
  createGitHubPort: (installationId: string, env: Env) => GitHubAppPort | null,
): Promise<GitHubAppPort | null> {
  const connections = await store.listConnections(tenantId);
  const ghConn = connections.find((c) => c.provider === "github");
  return ghConn ? createGitHubPort(ghConn.external_id, env) : null;
}

type ResolvedCronDeps = Required<
  Pick<
    CronRunnerDeps,
    "configLoader" | "createTelemetryPort" | "createGitHubPort"
  >
> &
  Pick<CronRunnerDeps, "onFindings">;

async function evaluateTenantTarget(
  store: TenantStore,
  tenantId: string,
  target: TargetRegistryEntry,
  github: GitHubAppPort | null,
  deps: ResolvedCronDeps,
  window: TimeWindow,
): Promise<TargetRunSummary> {
  let cfToken: string | null;
  try {
    cfToken = await store.getConnectionSecret(
      tenantId,
      "cloudflare",
      target.cloudflare_account_id,
    );
  } catch (error) {
    return {
      tenant_id: tenantId,
      target_id: target.target_id,
      findings: [],
      error: error instanceof Error ? error.message : String(error),
    };
  }
  return evaluateSingleTarget({
    tenantId,
    target,
    cfToken,
    github,
    configLoader: deps.configLoader,
    createTelemetryPort: deps.createTelemetryPort,
    onFindings: deps.onFindings,
    window,
  });
}

async function runTenantTargets(
  store: TenantStore,
  tenantId: string,
  env: Env,
  deps: ResolvedCronDeps,
  window: TimeWindow,
): Promise<readonly TargetRunSummary[]> {
  let targets: readonly TargetRegistryEntry[];
  let github: GitHubAppPort | null;
  try {
    [targets, github] = await Promise.all([
      store.listTargets(tenantId),
      resolveTenantGitHubPort(store, tenantId, env, deps.createGitHubPort),
    ]);
  } catch (error) {
    return [
      {
        tenant_id: tenantId,
        target_id: "*",
        findings: [],
        error: error instanceof Error ? error.message : String(error),
      },
    ];
  }
  const summaries: TargetRunSummary[] = [];
  for (const target of targets) {
    summaries.push(
      await evaluateTenantTarget(store, tenantId, target, github, deps, window),
    );
  }
  return summaries;
}

async function runMultiTenantBatch(
  store: TenantStore,
  env: Env,
  deps: ResolvedCronDeps,
  window: TimeWindow,
): Promise<readonly TargetRunSummary[]> {
  const tenants = await store.listTenants();
  const summaries: TargetRunSummary[] = [];
  for (const tenant of tenants) {
    const tenantResults = await runTenantTargets(
      store,
      tenant.tenant_id,
      env,
      deps,
      window,
    );
    summaries.push(...tenantResults);
  }
  return summaries;
}

async function runSingleTenantFallback(
  env: Env,
  deps: ResolvedCronDeps,
  window: TimeWindow,
): Promise<readonly TargetRunSummary[]> {
  const targets = parseTargetsRegistry(env.TARGETS_REGISTRY_JSON);
  const github = env.GITHUB_INSTALLATION_ID
    ? deps.createGitHubPort(env.GITHUB_INSTALLATION_ID, env)
    : null;
  const summaries: TargetRunSummary[] = [];
  for (const target of targets) {
    summaries.push(
      await evaluateSingleTarget({
        tenantId: "default",
        target,
        cfToken: env.CLOUDFLARE_API_TOKEN ?? null,
        github,
        configLoader: deps.configLoader,
        createTelemetryPort: deps.createTelemetryPort,
        onFindings: deps.onFindings,
        window,
      }),
    );
  }
  return summaries;
}

function resolveStore(env: Env, deps: CronRunnerDeps): TenantStore | null {
  if (deps.store) {
    return deps.store;
  }
  if (!env.DB || !env.ENCRYPTION_MASTER_KEY) {
    return null;
  }
  return new D1TenantStore(env.DB, env.ENCRYPTION_MASTER_KEY);
}

function resolveRunnerDeps(deps: CronRunnerDeps): ResolvedCronDeps {
  return {
    configLoader: deps.configLoader ?? new PullOnlyTargetConfigLoader(),
    createTelemetryPort:
      deps.createTelemetryPort ??
      ((token: string) => new CloudflareTelemetryAdapter(token)),
    createGitHubPort: deps.createGitHubPort ?? defaultCreateGitHubPort,
    ...(deps.onFindings ? { onFindings: deps.onFindings } : {}),
  };
}

/**
 * Scheduled deterministic FinOps/AIOps detection across all Tenants (ADR 0004 & 0005).
 * Never invokes an LLM; isolates failures per Target so one bad Tenant never stalls others.
 */
export async function runScheduledDetection(
  env: Env,
  deps: CronRunnerDeps = {},
): Promise<ScheduledDetectionResult> {
  const window = buildTimeWindow(deps.nowMs ? deps.nowMs() : Date.now());
  const resolvedDeps = resolveRunnerDeps(deps);
  const store = resolveStore(env, deps);
  const results = store
    ? await runMultiTenantBatch(store, env, resolvedDeps, window)
    : await runSingleTenantFallback(env, resolvedDeps, window);

  const totalFindings = results.reduce(
    (sum, item) => sum + item.findings.length,
    0,
  );
  return {
    evaluated_targets: results.length,
    total_findings: totalFindings,
    results,
  };
}
