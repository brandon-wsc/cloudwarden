import { CloudflareAiGatewayClient } from "../adapters/ai-gateway.js";
import {
  AiBudgetGuard,
  DEFAULT_GLOBAL_AI_DAILY_BUDGET_USD,
  DEFAULT_TENANT_AI_DAILY_BUDGET_USD,
  MemoryAiSpendStore,
  parseBudgetUsd,
  TenantStoreAiSpendAdapter,
} from "../ai/budget-guard.js";
import { triageFinding, type TriageResult } from "../ai/triage.js";
import type { ChannelAdapter, ChannelInboundEvent } from "../channels/types.js";
import type {
  ChannelThreadRef,
  Finding,
  Target,
} from "../domain/types.js";
import type { Env } from "../env.js";
import type { AiGatewayPort } from "../ports/ai-gateway.js";
import type { TenantStore } from "../ports/tenant-store.js";
import type { ToolRegistry } from "../tools/registry.js";
import type { IngestFindingResult } from "./incident-state.js";
import {
  HUMAN_DECISION_EVENT_TYPE,
  type HumanDecisionEvent,
  type RemediationWorkflowParams,
} from "./remediation-runner.js";

const ISOLATE_AI_SPEND_STORE = new MemoryAiSpendStore();

export interface WorkflowStarter {
  create(options: {
    readonly id: string;
    readonly params: RemediationWorkflowParams;
  }): Promise<unknown>;
}

export interface WorkflowEventSender {
  sendEvent(
    workflowId: string,
    event: { readonly type: string; readonly payload: HumanDecisionEvent },
  ): Promise<void>;
}

export interface FindingDispatchInput {
  readonly tenantId: string;
  readonly target: Target;
  readonly finding: Finding;
}

export interface FindingDispatchDeps {
  readonly incidentSession: DurableObjectNamespace;
  readonly channel: ChannelAdapter | null;
  readonly aiGateway: AiGatewayPort | null;
  readonly workflow: WorkflowStarter | null;
}

export interface FindingDispatchResult {
  readonly dispatched: boolean;
  readonly reason?: string;
  readonly incident_id?: string;
  readonly workflow_id?: string;
  readonly triage?: TriageResult;
}

async function postToIncidentSession<T>(
  namespace: DurableObjectNamespace,
  dedupKey: string,
  path: string,
  body: unknown,
): Promise<T> {
  const id = namespace.idFromName(dedupKey);
  const stub = namespace.get(id);
  const response = await stub.fetch(`https://incident-session${path}`, {
    method: "POST",
    headers: { "content-type": "application/json; charset=utf-8" },
    body: JSON.stringify(body),
  });
  if (!response.ok) {
    throw new Error(`IncidentSession ${path} failed with ${response.status}`);
  }
  return (await response.json()) as T;
}

function hasUsableThread(thread: ChannelThreadRef): boolean {
  return thread.channel_id.length > 0 && thread.thread_id.length > 0;
}

async function ensureChannelThread(
  input: FindingDispatchInput,
  existingThread: ChannelThreadRef,
  deps: FindingDispatchDeps,
): Promise<ChannelThreadRef> {
  if (!deps.channel) {
    return existingThread;
  }
  const thread = await deps.channel.postFinding(
    input.target,
    input.finding,
    hasUsableThread(existingThread) ? existingThread : undefined,
  );
  if (!hasUsableThread(existingThread)) {
    await postToIncidentSession(
      deps.incidentSession,
      input.finding.dedup_key,
      "/thread",
      thread,
    );
  }
  return thread;
}

/**
 * Routes a newly detected Finding into its deduplicated IncidentSession DO,
 * posts the deterministic notification to the Channel, runs bounded AI triage,
 * and starts RemediationWorkflow if a Proposal is produced.
 */
export async function handleDetectedFinding(
  input: FindingDispatchInput,
  deps: FindingDispatchDeps,
): Promise<FindingDispatchResult> {
  const ingested = await postToIncidentSession<
    IngestFindingResult & { readonly ok: boolean }
  >(deps.incidentSession, input.finding.dedup_key, "/findings", {
    tenant_id: input.tenantId,
    finding: input.finding,
  });

  if (ingested.deduplicated) {
    return {
      dispatched: false,
      reason: "deduplicated",
      incident_id: ingested.snapshot.incident.incident_id,
    };
  }
  if (ingested.snapshot.incident.status === "awaiting_approval") {
    return {
      dispatched: false,
      reason: "awaiting_approval",
      incident_id: ingested.snapshot.incident.incident_id,
    };
  }

  const thread = await ensureChannelThread(
    input,
    ingested.snapshot.incident.thread,
    deps,
  );

  const triage = await triageFinding({
    incidentId: ingested.snapshot.incident.incident_id,
    target: input.target,
    finding: input.finding,
    aiGateway: deps.aiGateway,
  });

  if (!triage.proposal || !deps.workflow) {
    return {
      dispatched: true,
      incident_id: ingested.snapshot.incident.incident_id,
      triage,
    };
  }

  const workflowId = triage.proposal.proposal_id;
  await deps.workflow.create({
    id: workflowId,
    params: {
      tenant_id: input.tenantId,
      incident_id: ingested.snapshot.incident.incident_id,
      dedup_key: input.finding.dedup_key,
      proposal: triage.proposal,
      target: input.target,
      thread,
      workflow_id: workflowId,
    },
  });

  return {
    dispatched: true,
    incident_id: ingested.snapshot.incident.incident_id,
    workflow_id: workflowId,
    triage,
  };
}

async function resolveTenantCapUsd(
  store: TenantStore | null,
  tenantId: string,
): Promise<number> {
  if (!store) {
    return DEFAULT_TENANT_AI_DAILY_BUDGET_USD;
  }
  const tenant = await store.getTenant(tenantId);
  return tenant?.ai_daily_budget_usd ?? DEFAULT_TENANT_AI_DAILY_BUDGET_USD;
}

export async function createAiGatewayForTenant(input: {
  readonly env: Env;
  readonly tenantId: string;
  readonly store: TenantStore | null;
  readonly toolRegistry?: ToolRegistry;
  readonly targets: readonly Target["registry"][];
}): Promise<AiGatewayPort | null> {
  if (!input.env.AI_GATEWAY_URL || !input.env.AI_GATEWAY_TOKEN) {
    return null;
  }
  const tenantCapUsd = await resolveTenantCapUsd(input.store, input.tenantId);
  const globalCapUsd = parseBudgetUsd(
    input.env.AI_DAILY_BUDGET_USD,
    DEFAULT_GLOBAL_AI_DAILY_BUDGET_USD,
  );
  const spendStore = input.store
    ? new TenantStoreAiSpendAdapter(input.store)
    : ISOLATE_AI_SPEND_STORE;

  return new CloudflareAiGatewayClient({
    gatewayUrl: input.env.AI_GATEWAY_URL,
    gatewayToken: input.env.AI_GATEWAY_TOKEN,
    budgetGuard: new AiBudgetGuard({
      tenantId: input.tenantId,
      tenantCapUsd,
      globalCapUsd,
      spendStore,
    }),
    ...(input.toolRegistry ? { toolRegistry: input.toolRegistry } : {}),
    toolContext: { targets: input.targets },
  });
}

export interface InboundDispatchResult {
  readonly handled: boolean;
  readonly kind: ChannelInboundEvent["kind"];
  readonly workflow_id?: string;
}

function defaultWorkflowEventSender(env: Env): WorkflowEventSender {
  return {
    async sendEvent(workflowId, event) {
      const instance = await env.REMEDIATION_WORKFLOW.get(workflowId);
      await instance.sendEvent(event);
    },
  };
}

/**
 * Routes verified Channel webhook events to the matching RemediationWorkflow
 * instance (for Approve/Dismiss clicks) or Incident thread handler.
 */
export async function dispatchInboundEvent(
  event: ChannelInboundEvent,
  env: Env,
  deps: { readonly workflowSender?: WorkflowEventSender } = {},
): Promise<InboundDispatchResult> {
  if (event.kind === "proposal_decision") {
    const sender = deps.workflowSender ?? defaultWorkflowEventSender(env);
    await sender.sendEvent(event.proposal_id, {
      type: HUMAN_DECISION_EVENT_TYPE,
      payload: {
        event_id: event.event_id,
        proposal_id: event.proposal_id,
        actor_id: event.actor_id,
        decision: event.decision,
        received_at: event.received_at,
      },
    });
    return {
      handled: true,
      kind: event.kind,
      workflow_id: event.proposal_id,
    };
  }

  return {
    handled: true,
    kind: event.kind,
  };
}
