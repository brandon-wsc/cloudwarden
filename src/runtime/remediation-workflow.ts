import {
  WorkflowEntrypoint,
  type WorkflowEvent,
  type WorkflowStep,
} from "cloudflare:workers";
import { GitHubAppClient } from "../adapters/github-app.js";
import {
  parseAllowedApproverIds,
  SlackAdapter,
} from "../channels/slack/adapter.js";
import type { ChannelAdapter } from "../channels/types.js";
import type { ChannelKind, DedupKey, Proposal } from "../domain/types.js";
import type { Env } from "../env.js";
import type { GitHubAppPort } from "../ports/github.js";
import type { TenantStore } from "../ports/tenant-store.js";
import { D1TenantStore } from "../storage/d1-tenant-store.js";
import {
  executeRemediationWorkflow,
  type HumanDecisionEvent,
  type IncidentSessionClient,
  type RemediationWorkflowParams,
  type RemediationWorkflowResult,
  type WorkflowStepLike,
} from "./remediation-runner.js";

export type {
  HumanDecisionEvent,
  RemediationWorkflowParams,
  RemediationWorkflowResult,
} from "./remediation-runner.js";

function resolveStore(env: Env): TenantStore | null {
  if (!env.DB || !env.ENCRYPTION_MASTER_KEY) {
    return null;
  }
  return new D1TenantStore(env.DB, env.ENCRYPTION_MASTER_KEY);
}

function createIncidentSessionClient(
  env: Env,
  dedupKey: DedupKey,
): IncidentSessionClient {
  const id = env.INCIDENT_SESSION.idFromName(dedupKey);
  const stub = env.INCIDENT_SESSION.get(id);

  const post = async (path: string, body: unknown): Promise<void> => {
    const response = await stub.fetch(`https://incident-session${path}`, {
      method: "POST",
      headers: { "content-type": "application/json; charset=utf-8" },
      body: JSON.stringify(body),
    });
    if (!response.ok) {
      throw new Error(`IncidentSession ${path} failed with ${response.status}`);
    }
  };

  return {
    attachProposal: (proposal: Proposal, workflowId: string) =>
      post("/proposal", { proposal, workflow_id: workflowId }),
    recordDecision: (decision: HumanDecisionEvent) =>
      post("/decision", decision),
    complete: (input) => post("/complete", input),
  };
}

async function resolveTenantSlackAdapter(
  env: Env,
  store: TenantStore,
  tenantId: string,
): Promise<ChannelAdapter | null> {
  const connections = await store.listConnections(tenantId);
  const slackConn = connections.find((c) => c.provider === "slack");
  if (!slackConn) {
    return null;
  }
  const botToken = await store.getConnectionSecret(
    tenantId,
    "slack",
    slackConn.external_id,
  );
  if (!botToken) {
    return null;
  }
  return new SlackAdapter({
    signingSecret: env.SLACK_SIGNING_SECRET ?? "",
    botToken,
    defaultChannelId: slackConn.metadata["channel_id"] ?? "",
    allowedApproverIds: new Set(),
  });
}

function resolveFallbackSlackAdapter(env: Env): ChannelAdapter | null {
  if (!env.SLACK_BOT_TOKEN) {
    return null;
  }
  return new SlackAdapter({
    signingSecret: env.SLACK_SIGNING_SECRET ?? "",
    botToken: env.SLACK_BOT_TOKEN,
    defaultChannelId: env.SLACK_DEFAULT_CHANNEL_ID ?? "",
    allowedApproverIds: parseAllowedApproverIds(env.ALLOWED_APPROVER_IDS),
  });
}

export async function resolveChannelAdapter(
  env: Env,
  store: TenantStore | null,
  tenantId: string,
  channelKind: ChannelKind,
): Promise<ChannelAdapter | null> {
  if (channelKind !== "slack") {
    return null;
  }
  if (store) {
    // Multi-tenant isolation (ADR 0005): never fall back to global Slack credentials.
    return resolveTenantSlackAdapter(env, store, tenantId);
  }
  return resolveFallbackSlackAdapter(env);
}

async function resolveGitHubPort(
  env: Env,
  store: TenantStore | null,
  tenantId: string,
): Promise<GitHubAppPort | null> {
  if (!env.GITHUB_APP_ID || !env.GITHUB_APP_PRIVATE_KEY) {
    return null;
  }
  let installationId = env.GITHUB_INSTALLATION_ID;
  if (store) {
    const connections = await store.listConnections(tenantId);
    const ghConn = connections.find((c) => c.provider === "github");
    installationId = ghConn?.external_id;
  }
  if (!installationId) {
    return null;
  }
  return new GitHubAppClient({
    appId: env.GITHUB_APP_ID,
    privateKeyPem: env.GITHUB_APP_PRIVATE_KEY,
    installationId,
  });
}

async function checkApproverAllowed(
  env: Env,
  store: TenantStore | null,
  tenantId: string,
  channelKind: ChannelKind,
  actorId: string,
): Promise<boolean> {
  if (store) {
    const approvers = await store.listApprovers(tenantId);
    return approvers.some(
      (a) => a.channel_kind === channelKind && a.channel_user_id === actorId,
    );
  }
  return parseAllowedApproverIds(env.ALLOWED_APPROVER_IDS).has(actorId);
}

/**
 * Cloudflare Workflow enforcing two-step human approval via step.waitForEvent
 * before any GitHub write executes (ADR 0001).
 */
export class RemediationWorkflow extends WorkflowEntrypoint<
  Env,
  RemediationWorkflowParams
> {
  override async run(
    event: WorkflowEvent<RemediationWorkflowParams>,
    step: WorkflowStep,
  ): Promise<RemediationWorkflowResult> {
    const params = event.payload;
    const store = resolveStore(this.env);
    const [channel, github] = await Promise.all([
      resolveChannelAdapter(
        this.env,
        store,
        params.tenant_id,
        params.thread.channel_kind,
      ),
      resolveGitHubPort(this.env, store, params.tenant_id),
    ]);

    return executeRemediationWorkflow(params, step as unknown as WorkflowStepLike, {
      channel,
      github,
      incidentSession: createIncidentSessionClient(this.env, params.dedup_key),
      isApproverAllowed: (tenantId, channelKind, actorId) =>
        checkApproverAllowed(this.env, store, tenantId, channelKind, actorId),
    });
  }
}
