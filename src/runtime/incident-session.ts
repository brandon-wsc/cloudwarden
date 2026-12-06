import { DurableObject } from "cloudflare:workers";
import type { Env } from "../env.js";

/**
 * Durable Object skeleton owning 1:1 state for one deduplicated Incident scope
 * (target, signal_kind, resource) and its Channel thread (ADR 0002).
 * Full persistence and investigation turn orchestration land in PR 3.
 */
export class IncidentSession extends DurableObject<Env> {
  override async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === "/status") {
      return Response.json({ status: "scaffold", ok: true });
    }
    return Response.json(
      { error: "not_implemented", pathname: url.pathname },
      { status: 501 },
    );
  }
}
