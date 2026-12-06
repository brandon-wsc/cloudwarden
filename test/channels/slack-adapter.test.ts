import { describe, expect, it } from "vitest";
import { ChannelRegistry } from "../../src/channels/registry.js";
import {
  parseAllowedApproverIds,
  SlackAdapter,
} from "../../src/channels/slack/adapter.js";
import type { ChannelAdapter } from "../../src/channels/types.js";

const SIGNING_SECRET = "test-slack-signing-secret";
const FIXED_NOW_MS = 1_765_000_000_000;
const FRESH_TS = String(Math.floor(FIXED_NOW_MS / 1000));

async function signBody(
  secret: string,
  timestamp: string,
  body: string,
): Promise<string> {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign(
    "HMAC",
    key,
    encoder.encode(`v0:${timestamp}:${body}`),
  );
  const hex = [...new Uint8Array(sig)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  return `v0=${hex}`;
}

async function signedRequest(
  body: string,
  options: {
    timestamp?: string;
    signature?: string;
    contentType?: string;
    retryNum?: string;
  } = {},
): Promise<Request> {
  const timestamp = options.timestamp ?? FRESH_TS;
  const signature =
    options.signature ?? (await signBody(SIGNING_SECRET, timestamp, body));
  const headers = new Headers({
    "content-type": options.contentType ?? "application/json",
    "x-slack-request-timestamp": timestamp,
    "x-slack-signature": signature,
  });
  if (options.retryNum) {
    headers.set("x-slack-retry-num", options.retryNum);
  }
  return new Request("https://cloudwarden.example/webhooks/slack/events", {
    method: "POST",
    headers,
    body,
  });
}

function makeAdapter(): SlackAdapter {
  return new SlackAdapter({
    signingSecret: SIGNING_SECRET,
    botToken: "xoxb-test",
    defaultChannelId: "C001",
    allowedApproverIds: parseAllowedApproverIds("U_BRANDON, U_SRE"),
  });
}

describe("SlackAdapter security and ACK boundary (ADR 0002)", () => {
  it("answers Slack url_verification when signature is valid", async () => {
    const adapter = makeAdapter();
    const req = await signedRequest(
      JSON.stringify({ type: "url_verification", challenge: "chal_123" }),
    );
    const result = await adapter.verifyAndParseWebhook(req, FIXED_NOW_MS);
    expect(result.ackResponse.status).toBe(200);
    expect(await result.ackResponse.json()).toEqual({ challenge: "chal_123" });
    expect(result.event).toBeUndefined();
  });

  it("rejects invalid HMAC signature and stale timestamps (>5 min)", async () => {
    const adapter = makeAdapter();
    const badSigReq = await signedRequest(JSON.stringify({ type: "event_callback" }), {
      signature: "v0=deadbeef",
    });
    const badSig = await adapter.verifyAndParseWebhook(badSigReq, FIXED_NOW_MS);
    expect(badSig.ackResponse.status).toBe(401);

    const staleTs = String(Math.floor(FIXED_NOW_MS / 1000) - 301);
    const staleReq = await signedRequest(JSON.stringify({ type: "event_callback" }), {
      timestamp: staleTs,
    });
    const stale = await adapter.verifyAndParseWebhook(staleReq, FIXED_NOW_MS);
    expect(stale.ackResponse.status).toBe(401);
  });

  it("deduplicates Slack retries via header and event_id", async () => {
    const adapter = makeAdapter();
    const payload = JSON.stringify({
      type: "event_callback",
      event_id: "Ev_001",
      event: {
        user: "U_BRANDON",
        channel: "C001",
        ts: "1765000000.000100",
        text: "why did D1 reads spike?",
      },
    });

    const first = await adapter.verifyAndParseWebhook(
      await signedRequest(payload),
      FIXED_NOW_MS,
    );
    expect(first.ackResponse.status).toBe(200);
    expect(first.event?.kind).toBe("operator_message");

    const duplicateId = await adapter.verifyAndParseWebhook(
      await signedRequest(payload),
      FIXED_NOW_MS,
    );
    expect(duplicateId.ackResponse.status).toBe(200);
    expect(duplicateId.event).toBeUndefined();

    const retryHeader = await adapter.verifyAndParseWebhook(
      await signedRequest(payload, { retryNum: "1" }),
      FIXED_NOW_MS,
    );
    expect(retryHeader.ackResponse.status).toBe(200);
    expect(retryHeader.event).toBeUndefined();
  });

  it("enforces ALLOWED_APPROVER_IDS on proposal approval actions", async () => {
    const adapter = makeAdapter();
    const makeInteraction = (userId: string, triggerId: string) =>
      new URLSearchParams({
        payload: JSON.stringify({
          type: "block_actions",
          trigger_id: triggerId,
          user: { id: userId },
          channel: { id: "C001" },
          message: { ts: "1765000000.000200" },
          actions: [{ action_id: "cloudwarden_approve", value: "prop_42" }],
        }),
      }).toString();

    const blocked = await adapter.verifyAndParseWebhook(
      await signedRequest(makeInteraction("U_INTRUDER", "trig_1"), {
        contentType: "application/x-www-form-urlencoded",
      }),
      FIXED_NOW_MS,
    );
    expect(blocked.ackResponse.status).toBe(403);
    expect(blocked.event).toBeUndefined();

    const allowed = await adapter.verifyAndParseWebhook(
      await signedRequest(makeInteraction("U_BRANDON", "trig_2"), {
        contentType: "application/x-www-form-urlencoded",
      }),
      FIXED_NOW_MS,
    );
    expect(allowed.ackResponse.status).toBe(200);
    expect(allowed.event).toMatchObject({
      kind: "proposal_decision",
      actor_id: "U_BRANDON",
      proposal_id: "prop_42",
      decision: "approve",
    });
  });

  it("uses injected async isApproverAllowed resolver with teamId in multi-tenant mode", async () => {
    const adapter = new SlackAdapter({
      signingSecret: SIGNING_SECRET,
      botToken: "xoxb-test",
      defaultChannelId: "C001",
      isApproverAllowed: async ({ actorId, teamId }) =>
        teamId === "T_ACME" && actorId === "U_TENANT_APPROVER",
    });

    const makeInteraction = (userId: string, teamId: string, triggerId: string) =>
      new URLSearchParams({
        payload: JSON.stringify({
          type: "block_actions",
          trigger_id: triggerId,
          team: { id: teamId },
          user: { id: userId },
          channel: { id: "C001" },
          message: { ts: "1765000000.000200" },
          actions: [{ action_id: "cloudwarden_approve", value: "prop_99" }],
        }),
      }).toString();

    const wrongTeam = await adapter.verifyAndParseWebhook(
      await signedRequest(makeInteraction("U_TENANT_APPROVER", "T_OTHER", "t1"), {
        contentType: "application/x-www-form-urlencoded",
      }),
      FIXED_NOW_MS,
    );
    expect(wrongTeam.ackResponse.status).toBe(403);
    expect(wrongTeam.event).toBeUndefined();

    const ok = await adapter.verifyAndParseWebhook(
      await signedRequest(makeInteraction("U_TENANT_APPROVER", "T_ACME", "t2"), {
        contentType: "application/x-www-form-urlencoded",
      }),
      FIXED_NOW_MS,
    );
    expect(ok.ackResponse.status).toBe(200);
    expect(ok.event?.kind).toBe("proposal_decision");
  });
});

describe("ChannelRegistry (non-Slack extensibility)", () => {
  it("registers and resolves multiple ChannelAdapter platforms", () => {
    const registry = new ChannelRegistry();
    const mockWhatsapp: ChannelAdapter = {
      channelKind: "whatsapp",
      verifyAndParseWebhook: async () => ({
        ackResponse: new Response("ok", { status: 200 }),
      }),
      postFinding: async () => ({
        channel_kind: "whatsapp",
        channel_id: "+85200000000",
        thread_id: "wa_msg_1",
      }),
      postProposal: async () => {},
      postMessage: async () => {},
    };

    registry.register(makeAdapter()).register(mockWhatsapp);
    expect(registry.listKinds()).toEqual(["slack", "whatsapp"]);
    expect(registry.get("whatsapp")).toBe(mockWhatsapp);
  });
});
