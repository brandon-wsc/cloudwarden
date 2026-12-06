import {
  AiBudgetGuard,
  DEFAULT_GLOBAL_AI_DAILY_BUDGET_USD,
  DEFAULT_TENANT_AI_DAILY_BUDGET_USD,
  parseBudgetUsd,
  TenantStoreAiSpendAdapter,
} from "./ai/budget-guard.js";
import { ChannelRegistry } from "./channels/registry.js";
import {
  parseAllowedApproverIds,
  SlackAdapter,
} from "./channels/slack/adapter.js";
import { MemoryEventDedupStore } from "./channels/types.js";
import { runScheduledDetection } from "./detection/cron-runner.js";
import { parseTargetsRegistry } from "./domain/target-config.js";
import type { Finding, Target } from "./domain/types.js";
import type { Env } from "./env.js";
import { handleMcpRequest, type McpAuthContext } from "./mcp/handler.js";
import { D1McpOAuthCodeStore, handleMcpOAuthRequest } from "./mcp/oauth.js";
import { handleOnboardingRequest } from "./onboarding/routes.js";
import {
  createAiGatewayForTenant,
  dispatchInboundEvent,
  handleDetectedFinding,
} from "./runtime/incident-router.js";
import { resolveChannelAdapter } from "./runtime/remediation-workflow.js";
import { resolveBaseUrl } from "./security/base-url.js";
import { D1TenantStore } from "./storage/d1-tenant-store.js";
import { PullOnlyTargetConfigLoader } from "./telemetry/config-loader.js";
import { createDefaultToolRegistry, type ToolContext } from "./tools/registry.js";

export { IncidentSession } from "./runtime/incident-session.js";
export { RemediationWorkflow } from "./runtime/remediation-workflow.js";

const DEFAULT_TOOL_REGISTRY = createDefaultToolRegistry();
const ISOLATE_DEDUP_STORE = new MemoryEventDedupStore();
const ISOLATE_CONFIG_LOADER = new PullOnlyTargetConfigLoader();

function createMultiTenantStore(env: Env): D1TenantStore | null {
  if (!env.DB || !env.ENCRYPTION_MASTER_KEY) {
    return null;
  }
  return new D1TenantStore(env.DB, env.ENCRYPTION_MASTER_KEY);
}

function buildChannelRegistry(env: Env): ChannelRegistry {
  const registry = new ChannelRegistry();
  const store = createMultiTenantStore(env);
  if (env.SLACK_SIGNING_SECRET) {
    registry.register(
      new SlackAdapter({
        signingSecret: env.SLACK_SIGNING_SECRET,
        botToken: env.SLACK_BOT_TOKEN ?? "",
        defaultChannelId: env.SLACK_DEFAULT_CHANNEL_ID ?? "",
        ...(store
          ? {
              isApproverAllowed: async ({ actorId, teamId }) =>
                teamId
                  ? store.isChannelApproverByExternalId(
                      "slack",
                      teamId,
                      "slack",
                      actorId,
                    )
                  : false,
            }
          : {
              allowedApproverIds: parseAllowedApproverIds(
                env.ALLOWED_APPROVER_IDS,
              ),
            }),
        dedupStore: ISOLATE_DEDUP_STORE,
      }),
    );
  }
  return registry;
}

async function handleScheduledFindings(
  env: Env,
  input: {
    readonly tenantId: string;
    readonly target: Target;
    readonly findings: readonly Finding[];
  },
): Promise<void> {
  const store =
    env.DB && env.ENCRYPTION_MASTER_KEY
      ? new D1TenantStore(env.DB, env.ENCRYPTION_MASTER_KEY)
      : null;
  const channel = await resolveChannelAdapter(
    env,
    store,
    input.tenantId,
    "slack",
  );
  const aiGateway = await createAiGatewayForTenant({
    env,
    tenantId: input.tenantId,
    store,
    toolRegistry: DEFAULT_TOOL_REGISTRY,
    targets: [input.target.registry],
  });
  for (const finding of input.findings) {
    await handleDetectedFinding(
      {
        tenantId: input.tenantId,
        target: input.target,
        finding,
      },
      {
        incidentSession: env.INCIDENT_SESSION,
        channel,
        aiGateway,
        workflow: env.REMEDIATION_WORKFLOW,
      },
    );
  }
}

async function handleWebhookRoute(
  pathname: string,
  request: Request,
  env: Env,
  ctx: ExecutionContext,
): Promise<Response> {
  const segments = pathname.split("/").filter(Boolean);
  const channelKind = segments[1] ?? "";
  const adapter = buildChannelRegistry(env).get(channelKind);
  if (!adapter) {
    return Response.json(
      { error: "channel_not_configured", channel: channelKind },
      { status: 404 },
    );
  }

  const result = await adapter.verifyAndParseWebhook(request);
  if (result.event) {
    ctx.waitUntil(dispatchInboundEvent(result.event, env));
  }
  return result.ackResponse;
}

function isMcpOrOAuthPathname(pathname: string): boolean {
  return (
    pathname === "/mcp" ||
    pathname === "/.well-known/oauth-protected-resource" ||
    pathname === "/.well-known/oauth-authorization-server" ||
    pathname === "/oauth/authorize" ||
    pathname === "/oauth/token"
  );
}

function isMultiTenantOAuthReady(env: Env): boolean {
  return Boolean(
    env.SESSION_SIGNING_SECRET &&
      env.SESSION_SIGNING_SECRET.length >= 32 &&
      env.DB &&
      env.ENCRYPTION_MASTER_KEY,
  );
}

async function resolveTenantMcpContext(
  env: Env,
  tenantId: string,
): Promise<ToolContext> {
  if (!env.DB || !env.ENCRYPTION_MASTER_KEY) {
    return { tenantId, targets: [], aiBudget: null };
  }
  const store = new D1TenantStore(env.DB, env.ENCRYPTION_MASTER_KEY);
  const [tenant, targets] = await Promise.all([
    store.getTenant(tenantId),
    store.listTargets(tenantId),
  ]);
  if (!tenant) {
    return { tenantId, targets: [], aiBudget: null };
  }
  const guard = new AiBudgetGuard({
    tenantId,
    tenantCapUsd: tenant.ai_daily_budget_usd ?? DEFAULT_TENANT_AI_DAILY_BUDGET_USD,
    globalCapUsd: parseBudgetUsd(
      env.AI_DAILY_BUDGET_USD,
      DEFAULT_GLOBAL_AI_DAILY_BUDGET_USD,
    ),
    spendStore: new TenantStoreAiSpendAdapter(store),
  });
  const evalResult = await guard.evaluate();
  return {
    tenantId,
    targets,
    aiBudget: {
      date_utc: evalResult.date_utc,
      spent_usd: evalResult.spent_usd,
      cap_usd: evalResult.cap_usd,
      tripped: evalResult.tripped,
    },
  };
}

async function resolveMcpToolContext(
  env: Env,
  auth: McpAuthContext,
): Promise<ToolContext> {
  if (auth.mode === "oauth") {
    return auth.tenantId
      ? resolveTenantMcpContext(env, auth.tenantId)
      : { tenantId: "", targets: [], aiBudget: null };
  }
  return { targets: parseTargetsRegistry(env.TARGETS_REGISTRY_JSON) };
}

function buildMcpOAuthRouteConfig(
  baseUrl: string,
  env: Env,
): {
  readonly oauthGuard:
    | { readonly signingSecret: string; readonly resourceMetadataUrl: string }
    | undefined;
  readonly routeConfig: Parameters<typeof handleMcpOAuthRequest>[1];
} {
  if (!isMultiTenantOAuthReady(env)) {
    return {
      oauthGuard: undefined,
      routeConfig: { baseUrl, codeStore: null },
    };
  }
  const store = createMultiTenantStore(env);
  const signingSecret = env.SESSION_SIGNING_SECRET!;
  return {
    oauthGuard: {
      signingSecret,
      resourceMetadataUrl: `${baseUrl}/.well-known/oauth-protected-resource`,
    },
    routeConfig: {
      baseUrl,
      signingSecret,
      codeStore: new D1McpOAuthCodeStore(env.DB!),
      ...(store
        ? {
            isSessionVersionValid: async (tenantId, sv) => {
              const tenant = await store.getTenant(tenantId);
              return tenant !== null && tenant.session_version === sv;
            },
          }
        : {}),
    },
  };
}

async function handleMcpAndOAuthRoutes(
  pathname: string,
  request: Request,
  env: Env,
): Promise<Response | null> {
  if (!isMcpOrOAuthPathname(pathname)) {
    return null;
  }
  const baseUrl = resolveBaseUrl(request, env);
  if (!baseUrl) {
    return Response.json(
      { error: "app_base_url_not_configured" },
      { status: 503 },
    );
  }
  const { oauthGuard, routeConfig } = buildMcpOAuthRouteConfig(baseUrl, env);
  const oauthResponse = await handleMcpOAuthRequest(request, routeConfig);
  if (oauthResponse) {
    return oauthResponse;
  }
  if (pathname !== "/mcp") {
    return null;
  }
  return handleMcpRequest(
    request,
    {
      teamDomain: env.CF_ACCESS_TEAM_DOMAIN,
      audience: env.CF_ACCESS_AUD,
    },
    DEFAULT_TOOL_REGISTRY,
    (auth) => resolveMcpToolContext(env, auth),
    oauthGuard,
  );
}

async function purgeExpiredOAuthRecords(env: Env): Promise<void> {
  if (!env.DB) {
    return;
  }
  const tasks: Promise<number>[] = [
    new D1McpOAuthCodeStore(env.DB).purgeExpiredCodes(),
  ];
  const store = createMultiTenantStore(env);
  if (store) {
    tasks.push(store.purgeExpiredOAuthStates());
  }
  await Promise.all(tasks);
}

export default {
  async fetch(
    request: Request,
    env: Env,
    ctx: ExecutionContext,
  ): Promise<Response> {
    const { pathname } = new URL(request.url);

    if (pathname === "/health") {
      return Response.json({
        ok: true,
        service: "cloudwarden",
        channels: buildChannelRegistry(env).listKinds(),
      });
    }

    if (pathname.startsWith("/webhooks/")) {
      return handleWebhookRoute(pathname, request, env, ctx);
    }

    const mcpOrOAuth = await handleMcpAndOAuthRoutes(pathname, request, env);
    if (mcpOrOAuth) {
      return mcpOrOAuth;
    }

    const onboardingResponse = await handleOnboardingRequest(request, env);
    if (onboardingResponse) {
      return onboardingResponse;
    }

    return Response.json({ error: "not_found" }, { status: 404 });
  },

  async scheduled(
    _controller: ScheduledController,
    env: Env,
    ctx: ExecutionContext,
  ): Promise<void> {
    ctx.waitUntil(
      Promise.all([
        purgeExpiredOAuthRecords(env),
        runScheduledDetection(env, {
          configLoader: ISOLATE_CONFIG_LOADER,
          onFindings: (input) => handleScheduledFindings(env, input),
        }),
      ]),
    );
  },
} satisfies ExportedHandler<Env>;
