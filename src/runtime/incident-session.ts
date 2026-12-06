import { DurableObject } from "cloudflare:workers";
import { z } from "zod";
import type { ChannelThreadRef, Finding, Proposal } from "../domain/types.js";
import type { Env } from "../env.js";
import {
  IncidentStateStore,
  TenantOwnershipError,
} from "./incident-state.js";

const threadRefSchema = z.object({
  channel_kind: z.string().min(1),
  channel_id: z.string(),
  thread_id: z.string(),
});

const costEstimateSchema = z.object({
  estimated_usd: z.number(),
  quota_percent: z.number().nullable(),
  pricing_as_of: z.string().min(1),
  is_estimate: z.literal(true),
});

const ingestFindingSchema = z.object({
  tenant_id: z.string().min(1),
  finding: z.object({
    finding_id: z.string().min(1),
    target_id: z.string().min(1),
    signal_kind: z.enum([
      "cost_budget",
      "quota_runway",
      "error_rate",
      "latency",
      "cron_failure",
      "custom_metric",
    ]),
    resource: z.string().min(1),
    dedup_key: z.string().min(1),
    severity: z.enum(["info", "warning", "critical"]),
    title: z.string().min(1),
    summary: z.string().min(1),
    evidence: z.record(z.string(), z.union([z.string(), z.number(), z.boolean()])),
    cost_estimate: costEstimateSchema.optional(),
    detected_at: z.string().min(1),
  }),
  thread: threadRefSchema.optional(),
});

const attachProposalSchema = z.object({
  workflow_id: z.string().min(1),
  proposal: z.object({
    proposal_id: z.string().min(1),
    incident_id: z.string().min(1),
    target_id: z.string().min(1),
    action_kind: z.enum(["draft_pr", "issue"]),
    matched_protected_paths: z.array(z.string()),
    title: z.string().min(1),
    root_cause: z.string().min(1),
    estimated_impact: z.string().min(1),
    file_changes: z.array(
      z.object({
        path: z.string().min(1),
        summary: z.string().min(1),
        diff: z.string().optional(),
      }),
    ),
    created_at: z.string().min(1),
  }),
});

const recordDecisionSchema = z.object({
  event_id: z.string().min(1),
  proposal_id: z.string().min(1),
  actor_id: z.string().min(1),
  decision: z.enum(["approve", "dismiss"]),
});

const completeRemediationSchema = z.object({
  status: z.enum(["remediated", "dismissed", "open", "resolved"]),
  event_id: z.string().min(1),
  actor_id: z.string().min(1),
  result_url: z.string().optional(),
  note: z.string().optional(),
});

const recordMessageSchema = z.object({
  event_id: z.string().min(1),
  actor_id: z.string().min(1),
  text: z.string().min(1),
});

async function parseJsonBody<T>(
  request: Request,
  schema: z.ZodType<T>,
): Promise<{ readonly ok: true; readonly data: T } | { readonly ok: false; readonly response: Response }> {
  let raw: unknown;
  try {
    raw = await request.json();
  } catch {
    return {
      ok: false,
      response: Response.json({ error: "invalid_json" }, { status: 400 }),
    };
  }
  const parsed = schema.safeParse(raw);
  if (!parsed.success) {
    return {
      ok: false,
      response: Response.json(
        { error: "validation_failed", issues: parsed.error.issues },
        { status: 400 },
      ),
    };
  }
  return { ok: true, data: parsed.data };
}

/**
 * Durable Object owning 1:1 SQLite state for one deduplicated Incident scope
 * (tenant_id, target_id, signal_kind, resource) and its Channel thread (ADR 0002).
 */
export class IncidentSession extends DurableObject<Env> {
  readonly #store: IncidentStateStore;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.#store = new IncidentStateStore(ctx.storage.sql);
  }

  override async fetch(request: Request): Promise<Response> {
    const { pathname } = new URL(request.url);
    if (request.method === "GET" && pathname === "/status") {
      return Response.json({ ok: true, snapshot: this.#store.getSnapshot() });
    }
    if (request.method !== "POST") {
      return Response.json({ error: "method_not_allowed" }, { status: 405 });
    }
    return this.#handlePost(pathname, request);
  }

  async #handlePost(pathname: string, request: Request): Promise<Response> {
    const handlers: Record<string, (req: Request) => Promise<Response>> = {
      "/findings": (req) => this.#handleIngestFinding(req),
      "/thread": (req) => this.#handleUpdateThread(req),
      "/proposal": (req) => this.#handleAttachProposal(req),
      "/decision": (req) => this.#handleRecordDecision(req),
      "/complete": (req) => this.#handleComplete(req),
      "/message": (req) => this.#handleMessage(req),
    };
    const handler = handlers[pathname];
    if (!handler) {
      return Response.json({ error: "not_found", pathname }, { status: 404 });
    }
    return handler(request);
  }

  async #handleIngestFinding(request: Request): Promise<Response> {
    const parsed = await parseJsonBody(request, ingestFindingSchema);
    if (!parsed.ok) {
      return parsed.response;
    }
    try {
      const result = this.#store.ingestFinding({
        tenant_id: parsed.data.tenant_id,
        finding: parsed.data.finding as Finding,
        ...(parsed.data.thread
          ? { thread: parsed.data.thread as ChannelThreadRef }
          : {}),
      });
      return Response.json({ ok: true, ...result });
    } catch (error) {
      if (error instanceof TenantOwnershipError) {
        return Response.json(
          { error: "tenant_mismatch", message: error.message },
          { status: 403 },
        );
      }
      throw error;
    }
  }

  async #handleUpdateThread(request: Request): Promise<Response> {
    const parsed = await parseJsonBody(request, threadRefSchema);
    if (!parsed.ok) {
      return parsed.response;
    }
    const snapshot = this.#store.updateThread(parsed.data as ChannelThreadRef);
    if (!snapshot) {
      return Response.json({ error: "incident_not_found" }, { status: 404 });
    }
    return Response.json({ ok: true, snapshot });
  }

  async #handleAttachProposal(request: Request): Promise<Response> {
    const parsed = await parseJsonBody(request, attachProposalSchema);
    if (!parsed.ok) {
      return parsed.response;
    }
    const snapshot = this.#store.attachProposal({
      proposal: parsed.data.proposal as Proposal,
      workflow_id: parsed.data.workflow_id,
    });
    if (!snapshot) {
      return Response.json({ error: "incident_not_found" }, { status: 404 });
    }
    return Response.json({ ok: true, snapshot });
  }

  async #handleRecordDecision(request: Request): Promise<Response> {
    const parsed = await parseJsonBody(request, recordDecisionSchema);
    if (!parsed.ok) {
      return parsed.response;
    }
    const result = this.#store.recordDecision(parsed.data);
    return Response.json(
      { ok: result.accepted, ...result },
      { status: result.accepted ? 200 : 409 },
    );
  }

  async #handleComplete(request: Request): Promise<Response> {
    const parsed = await parseJsonBody(request, completeRemediationSchema);
    if (!parsed.ok) {
      return parsed.response;
    }
    const snapshot = this.#store.completeRemediation(parsed.data);
    if (!snapshot) {
      return Response.json({ error: "incident_not_found" }, { status: 404 });
    }
    return Response.json({ ok: true, snapshot });
  }

  async #handleMessage(request: Request): Promise<Response> {
    const parsed = await parseJsonBody(request, recordMessageSchema);
    if (!parsed.ok) {
      return parsed.response;
    }
    const result = this.#store.recordMessage(parsed.data);
    if (!result.snapshot) {
      return Response.json({ error: "incident_not_found" }, { status: 404 });
    }
    return Response.json({ ok: true, ...result });
  }
}
