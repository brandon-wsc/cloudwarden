import type {
  ChannelKind,
  ChannelThreadRef,
  Finding,
  Proposal,
  Target,
} from "../domain/types.js";

export type ProposalDecision = "approve" | "dismiss";

export type ChannelInboundEvent =
  | {
      readonly kind: "operator_message";
      readonly event_id: string;
      readonly actor_id: string;
      readonly thread: ChannelThreadRef;
      readonly text: string;
      readonly received_at: string;
    }
  | {
      readonly kind: "proposal_decision";
      readonly event_id: string;
      readonly actor_id: string;
      readonly proposal_id: string;
      readonly decision: ProposalDecision;
      readonly thread: ChannelThreadRef;
      readonly received_at: string;
    };

export interface ChannelWebhookResult {
  readonly ackResponse: Response;
  readonly event?: ChannelInboundEvent;
}

export interface EventDedupStore {
  hasSeen(eventId: string): boolean;
  markSeen(eventId: string): void;
}

export class MemoryEventDedupStore implements EventDedupStore {
  readonly #seen = new Set<string>();

  hasSeen(eventId: string): boolean {
    return this.#seen.has(eventId);
  }

  markSeen(eventId: string): void {
    this.#seen.add(eventId);
  }
}

/**
 * Transport-agnostic Channel Adapter contract (ADR 0002).
 * Slack is v1; WhatsApp, Telegram, or Discord plug in by implementing this interface
 * without changing Incident, Workflow, or Tool code.
 */
export interface ChannelAdapter {
  readonly channelKind: ChannelKind;

  verifyAndParseWebhook(
    request: Request,
    nowMs?: number,
  ): Promise<ChannelWebhookResult>;

  postFinding(
    target: Target,
    finding: Finding,
    threadRef?: ChannelThreadRef,
  ): Promise<ChannelThreadRef>;

  postProposal(
    proposal: Proposal,
    threadRef: ChannelThreadRef,
  ): Promise<void>;

  postMessage(threadRef: ChannelThreadRef, text: string): Promise<void>;
}
