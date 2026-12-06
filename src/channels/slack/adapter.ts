import { z } from "zod";
import type {
  ChannelThreadRef,
  Finding,
  Proposal,
  Target,
} from "../../domain/types.js";
import {
  MemoryEventDedupStore,
  type ChannelAdapter,
  type ChannelInboundEvent,
  type ChannelWebhookResult,
  type EventDedupStore,
  type ProposalDecision,
} from "../types.js";

const MAX_REPLAY_WINDOW_SECONDS = 300;
const SLACK_SIGNATURE_VERSION = "v0";

export interface SlackApproverCheckInput {
  readonly actorId: string;
  readonly teamId?: string;
  readonly proposalId: string;
}

export type SlackApproverResolver = (
  input: SlackApproverCheckInput,
) => Promise<boolean>;

export interface SlackAdapterConfig {
  readonly signingSecret: string;
  readonly botToken: string;
  readonly defaultChannelId: string;
  readonly allowedApproverIds?: ReadonlySet<string>;
  readonly isApproverAllowed?: SlackApproverResolver;
  readonly dedupStore?: EventDedupStore;
  readonly fetchFn?: typeof fetch;
}

export function parseAllowedApproverIds(raw: string | undefined): Set<string> {
  if (!raw) {
    return new Set();
  }
  return new Set(
    raw
      .split(",")
      .map((id) => id.trim())
      .filter((id) => id.length > 0),
  );
}

function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) {
    return false;
  }
  let mismatch = 0;
  for (let i = 0; i < a.length; i += 1) {
    mismatch |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return mismatch === 0;
}

async function computeSlackSignature(
  signingSecret: string,
  timestamp: string,
  rawBody: string,
): Promise<string> {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(signingSecret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const baseString = `${SLACK_SIGNATURE_VERSION}:${timestamp}:${rawBody}`;
  const sigBuffer = await crypto.subtle.sign(
    "HMAC",
    key,
    encoder.encode(baseString),
  );
  const hex = [...new Uint8Array(sigBuffer)]
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
  return `${SLACK_SIGNATURE_VERSION}=${hex}`;
}

function isTimestampFresh(timestampHeader: string, nowMs: number): boolean {
  const parsedSeconds = Number(timestampHeader);
  if (!Number.isFinite(parsedSeconds) || parsedSeconds <= 0) {
    return false;
  }
  const driftSeconds = Math.abs(Math.floor(nowMs / 1000) - parsedSeconds);
  return driftSeconds <= MAX_REPLAY_WINDOW_SECONDS;
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" },
  });
}

function parseRawPayload(
  contentType: string,
  rawBody: string,
): Record<string, unknown> | null {
  try {
    if (contentType.includes("application/x-www-form-urlencoded")) {
      const form = new URLSearchParams(rawBody);
      const payload = form.get("payload");
      return payload ? (JSON.parse(payload) as Record<string, unknown>) : null;
    }
    return JSON.parse(rawBody) as Record<string, unknown>;
  } catch {
    return null;
  }
}

function parseDecisionAction(actionId: string): ProposalDecision | null {
  if (actionId === "cloudwarden_approve") {
    return "approve";
  }
  if (actionId === "cloudwarden_dismiss") {
    return "dismiss";
  }
  return null;
}

const slackInteractionSchema = z.object({
  trigger_id: z.string().min(1).optional(),
  team: z.object({ id: z.string().min(1) }).optional(),
  user: z.object({ id: z.string().min(1) }),
  channel: z.object({ id: z.string().min(1) }),
  message: z.object({
    ts: z.string().min(1).optional(),
    thread_ts: z.string().min(1).optional(),
  }),
  actions: z
    .array(
      z.object({
        action_id: z.string().min(1),
        value: z.string().min(1),
      }),
    )
    .min(1),
});

const slackMessageSchema = z.object({
  event_id: z.string().min(1),
  event: z.object({
    bot_id: z.string().optional(),
    subtype: z.string().optional(),
    user: z.string().min(1),
    channel: z.string().min(1),
    ts: z.string().min(1).optional(),
    thread_ts: z.string().min(1).optional(),
    text: z.string().min(1),
  }),
});

interface ExtractedInbound {
  readonly event: ChannelInboundEvent;
  readonly teamId?: string;
}

function toInteractionInbound(
  data: z.infer<typeof slackInteractionSchema>,
  nowIso: string,
): ExtractedInbound | null {
  const action = data.actions[0]!;
  const decision = parseDecisionAction(action.action_id);
  const threadId = data.message.thread_ts ?? data.message.ts;
  if (!decision || !threadId) {
    return null;
  }
  const event: ChannelInboundEvent = {
    kind: "proposal_decision",
    event_id: data.trigger_id ?? `${action.value}:${data.user.id}`,
    actor_id: data.user.id,
    proposal_id: action.value,
    decision,
    thread: {
      channel_kind: "slack",
      channel_id: data.channel.id,
      thread_id: threadId,
    },
    received_at: nowIso,
  };
  return data.team ? { event, teamId: data.team.id } : { event };
}

function extractInteractionEvent(
  payload: Record<string, unknown>,
  nowIso: string,
): ExtractedInbound | null {
  const parsed = slackInteractionSchema.safeParse(payload);
  return parsed.success ? toInteractionInbound(parsed.data, nowIso) : null;
}

function isHumanThreadMessage(
  event: z.infer<typeof slackMessageSchema>["event"],
): boolean {
  return !event.bot_id && !event.subtype && event.text.trim().length > 0;
}

function extractMessageEvent(
  payload: Record<string, unknown>,
  nowIso: string,
): ChannelInboundEvent | null {
  const parsed = slackMessageSchema.safeParse(payload);
  if (!parsed.success) {
    return null;
  }
  const { event_id: eventId, event } = parsed.data;
  const threadId = event.thread_ts ?? event.ts;
  if (!threadId || !isHumanThreadMessage(event)) {
    return null;
  }

  return {
    kind: "operator_message",
    event_id: eventId,
    actor_id: event.user,
    thread: {
      channel_kind: "slack",
      channel_id: event.channel,
      thread_id: threadId,
    },
    text: event.text.trim(),
    received_at: nowIso,
  };
}

function extractSlackAuthHeaders(
  request: Request,
  nowMs: number,
): { readonly timestamp: string; readonly signature: string } | null {
  const timestamp = request.headers.get("x-slack-request-timestamp");
  const signature = request.headers.get("x-slack-signature");
  if (!timestamp || !signature || !isTimestampFresh(timestamp, nowMs)) {
    return null;
  }
  return { timestamp, signature };
}

function buildSlackMessageBody(
  channel: string,
  text: string,
  threadTs?: string,
  blocks?: readonly Record<string, unknown>[],
): string {
  return JSON.stringify({
    channel,
    text,
    ...(threadTs ? { thread_ts: threadTs } : {}),
    ...(blocks ? { blocks } : {}),
  });
}

export class SlackAdapter implements ChannelAdapter {
  readonly channelKind = "slack" as const;
  readonly #config: SlackAdapterConfig;
  readonly #dedup: EventDedupStore;
  readonly #fetch: typeof fetch;

  constructor(config: SlackAdapterConfig) {
    this.#config = config;
    this.#dedup = config.dedupStore ?? new MemoryEventDedupStore();
    this.#fetch = config.fetchFn ?? fetch;
  }

  async verifyAndParseWebhook(
    request: Request,
    nowMs = Date.now(),
  ): Promise<ChannelWebhookResult> {
    const auth = extractSlackAuthHeaders(request, nowMs);
    if (!auth) {
      return { ackResponse: jsonResponse({ error: "invalid_timestamp" }, 401) };
    }

    const rawBody = await request.text();
    const expected = await computeSlackSignature(
      this.#config.signingSecret,
      auth.timestamp,
      rawBody,
    );
    if (!timingSafeEqual(auth.signature, expected)) {
      return { ackResponse: jsonResponse({ error: "invalid_signature" }, 401) };
    }

    return this.#routeVerifiedPayload(request, rawBody, nowMs);
  }

  async #routeVerifiedPayload(
    request: Request,
    rawBody: string,
    nowMs: number,
  ): Promise<ChannelWebhookResult> {
    const contentType = request.headers.get("content-type") ?? "";
    const payload = parseRawPayload(contentType, rawBody);
    if (!payload) {
      return { ackResponse: jsonResponse({ error: "invalid_payload" }, 400) };
    }

    if (payload["type"] === "url_verification") {
      return { ackResponse: jsonResponse({ challenge: payload["challenge"] }) };
    }

    if (request.headers.get("x-slack-retry-num")) {
      return { ackResponse: jsonResponse({ ok: true, deduplicated: true }) };
    }

    return this.#finalizeInboundEvent(payload, new Date(nowMs).toISOString());
  }

  async #isDecisionUnauthorized(
    event: ChannelInboundEvent,
    teamId?: string,
  ): Promise<boolean> {
    if (event.kind !== "proposal_decision") {
      return false;
    }
    if (this.#config.isApproverAllowed) {
      const allowed = await this.#config.isApproverAllowed({
        actorId: event.actor_id,
        ...(teamId ? { teamId } : {}),
        proposalId: event.proposal_id,
      });
      return !allowed;
    }
    return !(this.#config.allowedApproverIds?.has(event.actor_id) ?? false);
  }

  async #finalizeInboundEvent(
    payload: Record<string, unknown>,
    nowIso: string,
  ): Promise<ChannelWebhookResult> {
    const extracted: ExtractedInbound | null =
      payload["type"] === "block_actions"
        ? extractInteractionEvent(payload, nowIso)
        : (() => {
            const event = extractMessageEvent(payload, nowIso);
            return event ? { event } : null;
          })();

    if (!extracted) {
      return { ackResponse: jsonResponse({ ok: true }) };
    }

    const { event, teamId } = extracted;
    if (this.#dedup.hasSeen(event.event_id)) {
      return { ackResponse: jsonResponse({ ok: true, deduplicated: true }) };
    }
    this.#dedup.markSeen(event.event_id);

    if (await this.#isDecisionUnauthorized(event, teamId)) {
      return {
        ackResponse: jsonResponse({ error: "approver_not_allowed" }, 403),
      };
    }

    return { ackResponse: jsonResponse({ ok: true }), event };
  }

  async postFinding(
    target: Target,
    finding: Finding,
    threadRef?: ChannelThreadRef,
  ): Promise<ChannelThreadRef> {
    const channelId = threadRef?.channel_id ?? this.#config.defaultChannelId;
    const text = `[${finding.severity.toUpperCase()}] ${target.config.target_id}: ${finding.title}\n${finding.summary}`;
    const ts = await this.#postSlackMessage(
      channelId,
      text,
      threadRef?.thread_id,
    );
    return {
      channel_kind: "slack",
      channel_id: channelId,
      thread_id: threadRef?.thread_id ?? ts,
    };
  }

  async postProposal(
    proposal: Proposal,
    threadRef: ChannelThreadRef,
  ): Promise<void> {
    const actionLabel =
      proposal.action_kind === "issue"
        ? "GitHub Issue (Protected Path downgrade)"
        : "GitHub Draft PR";
    const text = [
      `Proposal ${proposal.proposal_id} (${actionLabel}): ${proposal.title}`,
      `Root cause: ${proposal.root_cause}`,
      `Impact: ${proposal.estimated_impact}`,
    ].join("\n");
    const blocks = [
      { type: "section", text: { type: "mrkdwn", text } },
      {
        type: "actions",
        elements: [
          {
            type: "button",
            style: "primary",
            text: { type: "plain_text", text: "Approve" },
            action_id: "cloudwarden_approve",
            value: proposal.proposal_id,
          },
          {
            type: "button",
            style: "danger",
            text: { type: "plain_text", text: "Dismiss" },
            action_id: "cloudwarden_dismiss",
            value: proposal.proposal_id,
          },
        ],
      },
    ];
    await this.#postSlackMessage(
      threadRef.channel_id,
      text,
      threadRef.thread_id,
      blocks,
    );
  }

  async postMessage(threadRef: ChannelThreadRef, text: string): Promise<void> {
    await this.#postSlackMessage(threadRef.channel_id, text, threadRef.thread_id);
  }

  async #postSlackMessage(
    channel: string,
    text: string,
    threadTs?: string,
    blocks?: readonly Record<string, unknown>[],
  ): Promise<string> {
    const response = await this.#fetch(
      "https://slack.com/api/chat.postMessage",
      {
        method: "POST",
        headers: {
          authorization: `Bearer ${this.#config.botToken}`,
          "content-type": "application/json; charset=utf-8",
        },
        body: buildSlackMessageBody(channel, text, threadTs, blocks),
      },
    );
    const data = (await response.json()) as {
      ok: boolean;
      ts?: string;
      error?: string;
    };
    if (!response.ok || !data.ok || !data.ts) {
      throw new Error(
        `Slack chat.postMessage failed: ${data.error ?? response.status}`,
      );
    }
    return data.ts;
  }
}
