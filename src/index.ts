import { ChannelRegistry } from "./channels/registry.js";
import {
  parseAllowedApproverIds,
  SlackAdapter,
} from "./channels/slack/adapter.js";
import {
  MemoryEventDedupStore,
  type ChannelInboundEvent,
} from "./channels/types.js";
import { runScheduledDetection } from "./detection/cron-runner.js";
import { parseTargetsRegistry } from "./domain/target-config.js";
import type { Env } from "./env.js";
import { handleMcpRequest } from "./mcp/handler.js";
import { handleOnboardingRequest } from "./onboarding/routes.js";
import { PullOnlyTargetConfigLoader } from "./telemetry/config-loader.js";
import { createDefaultToolRegistry } from "./tools/registry.js";

export { IncidentSession } from "./runtime/incident-session.js";
export { RemediationWorkflow } from "./runtime/remediation-workflow.js";

const DEFAULT_TOOL_REGISTRY = createDefaultToolRegistry();
const ISOLATE_DEDUP_STORE = new MemoryEventDedupStore();
const ISOLATE_CONFIG_LOADER = new PullOnlyTargetConfigLoader();

function buildChannelRegistry(env: Env): ChannelRegistry {
  const registry = new ChannelRegistry();
  if (env.SLACK_SIGNING_SECRET) {
    registry.register(
      new SlackAdapter({
        signingSecret: env.SLACK_SIGNING_SECRET,
        botToken: env.SLACK_BOT_TOKEN ?? "",
        defaultChannelId: env.SLACK_DEFAULT_CHANNEL_ID ?? "",
        allowedApproverIds: parseAllowedApproverIds(env.ALLOWED_APPROVER_IDS),
        dedupStore: ISOLATE_DEDUP_STORE,
      }),
    );
  }
  return registry;
}

async function dispatchInboundEvent(
  event: ChannelInboundEvent,
  _env: Env,
): Promise<void> {
  // Wired to IncidentSession DO & RemediationWorkflow in PR 3.
  void event;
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

    if (pathname === "/mcp") {
      return handleMcpRequest(
        request,
        {
          teamDomain: env.CF_ACCESS_TEAM_DOMAIN,
          audience: env.CF_ACCESS_AUD,
        },
        DEFAULT_TOOL_REGISTRY,
        () => ({ targets: parseTargetsRegistry(env.TARGETS_REGISTRY_JSON) }),
      );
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
      runScheduledDetection(env, { configLoader: ISOLATE_CONFIG_LOADER }),
    );
  },
} satisfies ExportedHandler<Env>;
