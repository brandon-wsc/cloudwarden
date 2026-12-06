import { describe, expect, it } from "vitest";
import { buildDedupKey, type Finding, type Proposal } from "../../src/domain/types.js";
import {
  IncidentStateStore,
  TenantOwnershipError,
  type SqlStorageLike,
} from "../../src/runtime/incident-state.js";

/**
 * Minimal in-memory SQLite fake supporting the exact queries used by IncidentStateStore.
 */
class FakeIncidentSqlStorage implements SqlStorageLike {
  meta: Record<string, unknown> | null = null;
  readonly findings = new Map<string, Record<string, unknown>>();
  readonly events = new Map<string, Record<string, unknown>>();

  exec(query: string, ...bindings: unknown[]) {
    const normalized = query.replace(/\s+/g, " ").trim();

    if (normalized.startsWith("CREATE TABLE")) {
      return { toArray: () => [] };
    }
    if (normalized.startsWith("SELECT * FROM incident_meta")) {
      return { toArray: () => (this.meta ? [{ ...this.meta }] : []) };
    }
    if (normalized.startsWith("INSERT INTO incident_meta")) {
      this.meta = {
        id: 1,
        incident_id: bindings[0],
        tenant_id: bindings[1],
        target_id: bindings[2],
        dedup_key: bindings[3],
        status: "open",
        thread_json: bindings[4],
        active_proposal_json: null,
        active_workflow_id: null,
        opened_at: bindings[5],
        updated_at: bindings[6],
      };
      return { toArray: () => [] };
    }
    if (normalized.startsWith("UPDATE incident_meta SET status = ?, thread_json = ?")) {
      if (this.meta) {
        this.meta["status"] = bindings[0];
        this.meta["thread_json"] = bindings[1];
        this.meta["updated_at"] = bindings[2];
      }
      return { toArray: () => [] };
    }
    if (normalized.startsWith("UPDATE incident_meta SET thread_json = ?")) {
      if (this.meta) {
        this.meta["thread_json"] = bindings[0];
        this.meta["updated_at"] = bindings[1];
      }
      return { toArray: () => [] };
    }
    if (normalized.startsWith("UPDATE incident_meta SET status = 'awaiting_approval'")) {
      if (this.meta) {
        this.meta["status"] = "awaiting_approval";
        this.meta["active_proposal_json"] = bindings[0];
        this.meta["active_workflow_id"] = bindings[1];
        this.meta["updated_at"] = bindings[2];
      }
      return { toArray: () => [] };
    }
    if (normalized.startsWith("UPDATE incident_meta SET status = ?, active_proposal_json = NULL")) {
      if (this.meta) {
        this.meta["status"] = bindings[0];
        this.meta["active_proposal_json"] = null;
        this.meta["active_workflow_id"] = null;
        this.meta["updated_at"] = bindings[1];
      }
      return { toArray: () => [] };
    }
    if (normalized.startsWith("UPDATE incident_meta SET updated_at = ?")) {
      if (this.meta) {
        this.meta["updated_at"] = bindings[0];
      }
      return { toArray: () => [] };
    }
    if (normalized.startsWith("SELECT finding_id, payload_json FROM incident_findings")) {
      return { toArray: () => [...this.findings.values()] };
    }
    if (normalized.startsWith("SELECT finding_id FROM incident_findings WHERE finding_id = ?")) {
      const row = this.findings.get(String(bindings[0]));
      return { toArray: () => (row ? [{ finding_id: row["finding_id"] }] : []) };
    }
    if (normalized.startsWith("INSERT INTO incident_findings")) {
      this.findings.set(String(bindings[0]), {
        finding_id: bindings[0],
        payload_json: bindings[1],
        ingested_at: bindings[2],
      });
      return { toArray: () => [] };
    }
    if (normalized.startsWith("SELECT event_id, kind, actor_id, payload_json, created_at FROM incident_events")) {
      return { toArray: () => [...this.events.values()] };
    }
    if (normalized.startsWith("SELECT event_id FROM incident_events WHERE event_id = ?")) {
      const row = this.events.get(String(bindings[0]));
      return { toArray: () => (row ? [{ event_id: row["event_id"] }] : []) };
    }
    if (normalized.startsWith("INSERT INTO incident_events")) {
      this.events.set(String(bindings[0]), {
        event_id: bindings[0],
        kind: bindings[1],
        actor_id: bindings[2],
        payload_json: bindings[3],
        created_at: bindings[4],
      });
      return { toArray: () => [] };
    }

    throw new Error(`Unhandled SQL in test fake: ${normalized}`);
  }
}

function makeFinding(id: string): Finding {
  return {
    finding_id: id,
    target_id: "edge-api",
    signal_kind: "cost_budget",
    resource: "account:acc-1",
    dedup_key: buildDedupKey("ten_1", "edge-api", "cost_budget", "account:acc-1"),
    severity: "warning",
    title: "Monthly spend warning",
    summary: "Projected spend exceeded 80% of monthly budget.",
    evidence: { projected_usd: 42 },
    detected_at: "2026-12-06T12:00:00.000Z",
  };
}

function makeProposal(incidentId: string): Proposal {
  return {
    proposal_id: "prop_123",
    incident_id: incidentId,
    target_id: "edge-api",
    action_kind: "draft_pr",
    matched_protected_paths: [],
    title: "Enable KV cache layer",
    root_cause: "Uncached D1 reads on hot path",
    estimated_impact: "Cuts D1 read cost by ~65%",
    file_changes: [
      { path: "src/cache.ts", summary: "Add edge cache wrapper", diff: "export const ttl = 60;" },
    ],
    created_at: "2026-12-06T12:01:00.000Z",
  };
}

describe("IncidentStateStore", () => {
  it("ingests findings, deduplicates repeats, and drives full lifecycle transitions", () => {
    const sql = new FakeIncidentSqlStorage();
    const store = new IncidentStateStore(sql, () => "2026-12-06T12:00:00.000Z");

    expect(store.getSnapshot()).toBeNull();

    const first = store.ingestFinding({
      tenant_id: "ten_1",
      finding: makeFinding("fnd_1"),
      thread: { channel_kind: "slack", channel_id: "C1", thread_id: "1700.1" },
    });
    expect(first.created).toBe(true);
    expect(first.deduplicated).toBe(false);
    expect(first.snapshot.incident.status).toBe("open");

    const dup = store.ingestFinding({
      tenant_id: "ten_1",
      finding: makeFinding("fnd_1"),
    });
    expect(dup.created).toBe(false);
    expect(dup.deduplicated).toBe(true);
    expect(dup.snapshot.findings).toHaveLength(1);

    const proposal = makeProposal(first.snapshot.incident.incident_id);
    const attached = store.attachProposal({ proposal, workflow_id: "wf_123" });
    expect(attached?.incident.status).toBe("awaiting_approval");
    expect(attached?.active_workflow_id).toBe("wf_123");

    // Rejects mismatched proposal_id
    const wrongProposal = store.recordDecision({
      event_id: "evt_wrong",
      proposal_id: "prop_other",
      actor_id: "U_ADMIN",
      decision: "approve",
    });
    expect(wrongProposal.accepted).toBe(false);
    expect(wrongProposal.reason).toBe("no_matching_active_proposal");

    // Accepts matching decision and deduplicates retry
    const okDecision = store.recordDecision({
      event_id: "evt_approve_1",
      proposal_id: "prop_123",
      actor_id: "U_ADMIN",
      decision: "approve",
    });
    expect(okDecision.accepted).toBe(true);
    expect(okDecision.deduplicated).toBe(false);

    const retryDecision = store.recordDecision({
      event_id: "evt_approve_1",
      proposal_id: "prop_123",
      actor_id: "U_ADMIN",
      decision: "approve",
    });
    expect(retryDecision.accepted).toBe(true);
    expect(retryDecision.deduplicated).toBe(true);

    // Complete transitions to remediated and clears active proposal
    const completed = store.completeRemediation({
      status: "remediated",
      event_id: "evt_done",
      actor_id: "U_ADMIN",
      result_url: "https://github.com/acme/edge-api/pull/42",
    });
    expect(completed?.incident.status).toBe("remediated");
    expect(completed?.active_proposal).toBeNull();

    // New finding after terminal state reopens the incident cleanly
    const reopened = store.ingestFinding({
      tenant_id: "ten_1",
      finding: makeFinding("fnd_2"),
    });
    expect(reopened.created).toBe(false);
    expect(reopened.deduplicated).toBe(false);
    expect(reopened.snapshot.incident.status).toBe("open");
    expect(reopened.snapshot.findings).toHaveLength(2);
  });

  it("rejects findings with mismatched tenant_id or dedup_key prefix", () => {
    const sql = new FakeIncidentSqlStorage();
    const store = new IncidentStateStore(sql, () => "2026-12-06T12:00:00.000Z");

    expect(() =>
      store.ingestFinding({
        tenant_id: "ten_other",
        finding: makeFinding("fnd_bad_prefix"),
      }),
    ).toThrow(TenantOwnershipError);

    store.ingestFinding({
      tenant_id: "ten_1",
      finding: makeFinding("fnd_owner"),
    });

    const otherTenantFinding: Finding = {
      ...makeFinding("fnd_cross"),
      dedup_key: buildDedupKey("ten_2", "edge-api", "cost_budget", "account:acc-1"),
    };
    expect(() =>
      store.ingestFinding({
        tenant_id: "ten_2",
        finding: otherTenantFinding,
      }),
    ).toThrow(TenantOwnershipError);
  });
});
