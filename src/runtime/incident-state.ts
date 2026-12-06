import type {
  ChannelThreadRef,
  DedupKey,
  Finding,
  Incident,
  IncidentStatus,
  Proposal,
} from "../domain/types.js";

export interface SqlCursorLike {
  toArray(): Record<string, unknown>[];
}

export interface SqlStorageLike {
  exec(query: string, ...bindings: unknown[]): SqlCursorLike;
}

export interface IncidentEventRecord {
  readonly event_id: string;
  readonly kind: string;
  readonly actor_id: string;
  readonly payload: Readonly<Record<string, unknown>>;
  readonly created_at: string;
}

export interface IncidentSessionSnapshot {
  readonly tenant_id: string;
  readonly incident: Incident;
  readonly findings: readonly Finding[];
  readonly active_proposal: Proposal | null;
  readonly active_workflow_id: string | null;
  readonly events: readonly IncidentEventRecord[];
}

export interface IngestFindingInput {
  readonly tenant_id: string;
  readonly finding: Finding;
  readonly thread?: ChannelThreadRef;
}

export interface IngestFindingResult {
  readonly created: boolean;
  readonly deduplicated: boolean;
  readonly snapshot: IncidentSessionSnapshot;
}

export interface AttachProposalInput {
  readonly proposal: Proposal;
  readonly workflow_id: string;
}

export interface RecordDecisionInput {
  readonly event_id: string;
  readonly proposal_id: string;
  readonly actor_id: string;
  readonly decision: "approve" | "dismiss";
}

export interface RecordDecisionResult {
  readonly accepted: boolean;
  readonly deduplicated: boolean;
  readonly reason?: string;
  readonly snapshot: IncidentSessionSnapshot | null;
}

export interface CompleteRemediationInput {
  readonly status: "remediated" | "dismissed" | "open" | "resolved";
  readonly event_id: string;
  readonly actor_id: string;
  readonly result_url?: string;
  readonly note?: string;
}

export interface RecordMessageInput {
  readonly event_id: string;
  readonly actor_id: string;
  readonly text: string;
}

interface IncidentMetaRow {
  readonly incident_id: string;
  readonly tenant_id: string;
  readonly target_id: string;
  readonly dedup_key: string;
  readonly status: IncidentStatus;
  readonly thread_json: string;
  readonly active_proposal_json: string | null;
  readonly active_workflow_id: string | null;
  readonly opened_at: string;
  readonly updated_at: string;
}

interface FindingRow {
  readonly finding_id: string;
  readonly payload_json: string;
}

interface EventRow {
  readonly event_id: string;
  readonly kind: string;
  readonly actor_id: string;
  readonly payload_json: string;
  readonly created_at: string;
}

const DEFAULT_PENDING_THREAD: ChannelThreadRef = {
  channel_kind: "slack",
  channel_id: "",
  thread_id: "",
};

const TERMINAL_STATUSES = new Set<IncidentStatus>([
  "remediated",
  "dismissed",
  "resolved",
]);

export class TenantOwnershipError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "TenantOwnershipError";
  }
}

function generateIncidentId(): string {
  return `inc_${crypto.randomUUID().replaceAll("-", "").slice(0, 12)}`;
}

/**
 * SQLite-backed state machine for one IncidentSession Durable Object (ADR 0002).
 * Accepts a minimal SqlStorageLike interface so it runs identically on DO SQLite
 * and in-memory test fakes.
 */
export class IncidentStateStore {
  readonly #sql: SqlStorageLike;
  readonly #nowIso: () => string;
  #initialized = false;

  constructor(sql: SqlStorageLike, nowIso: () => string = () => new Date().toISOString()) {
    this.#sql = sql;
    this.#nowIso = nowIso;
  }

  ensureSchema(): void {
    if (this.#initialized) {
      return;
    }
    this.#sql.exec(`
      CREATE TABLE IF NOT EXISTS incident_meta (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        incident_id TEXT NOT NULL,
        tenant_id TEXT NOT NULL,
        target_id TEXT NOT NULL,
        dedup_key TEXT NOT NULL,
        status TEXT NOT NULL,
        thread_json TEXT NOT NULL,
        active_proposal_json TEXT,
        active_workflow_id TEXT,
        opened_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      )
    `);
    this.#sql.exec(`
      CREATE TABLE IF NOT EXISTS incident_findings (
        finding_id TEXT PRIMARY KEY,
        payload_json TEXT NOT NULL,
        ingested_at TEXT NOT NULL
      )
    `);
    this.#sql.exec(`
      CREATE TABLE IF NOT EXISTS incident_events (
        event_id TEXT PRIMARY KEY,
        kind TEXT NOT NULL,
        actor_id TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      )
    `);
    this.#initialized = true;
  }

  getSnapshot(): IncidentSessionSnapshot | null {
    this.ensureSchema();
    const meta = this.#readMeta();
    if (!meta) {
      return null;
    }
    const findings = this.#readFindings();
    const events = this.#readEvents();
    const thread = JSON.parse(meta.thread_json) as ChannelThreadRef;
    const activeProposal = meta.active_proposal_json
      ? (JSON.parse(meta.active_proposal_json) as Proposal)
      : null;

    return {
      tenant_id: meta.tenant_id,
      incident: {
        incident_id: meta.incident_id,
        target_id: meta.target_id,
        dedup_key: meta.dedup_key as DedupKey,
        status: meta.status,
        thread,
        finding_ids: findings.map((f) => f.finding_id),
        opened_at: meta.opened_at,
        updated_at: meta.updated_at,
      },
      findings,
      active_proposal: activeProposal,
      active_workflow_id: meta.active_workflow_id,
      events,
    };
  }

  #assertTenantOwnership(
    tenantId: string,
    dedupKey: string,
    existing: IncidentMetaRow | null,
  ): void {
    if (!dedupKey.startsWith(`${tenantId}:`)) {
      throw new TenantOwnershipError(
        "Finding dedup_key must be prefixed with its tenant_id.",
      );
    }
    if (existing && existing.tenant_id !== tenantId) {
      throw new TenantOwnershipError(
        "IncidentSession belongs to a different tenant.",
      );
    }
  }

  ingestFinding(input: IngestFindingInput): IngestFindingResult {
    this.ensureSchema();
    const existing = this.#readMeta();
    this.#assertTenantOwnership(
      input.tenant_id,
      input.finding.dedup_key,
      existing,
    );
    if (!existing) {
      return this.#createIncidentWithFinding(input);
    }

    const alreadySeen = this.#hasFinding(input.finding.finding_id);
    if (alreadySeen) {
      return {
        created: false,
        deduplicated: true,
        snapshot: this.getSnapshot()!,
      };
    }

    const now = this.#nowIso();
    const nextStatus: IncidentStatus = TERMINAL_STATUSES.has(existing.status)
      ? "open"
      : existing.status;
    this.#insertFinding(input.finding, now);
    this.#sql.exec(
      `UPDATE incident_meta
       SET status = ?, thread_json = ?, updated_at = ?
       WHERE id = 1`,
      nextStatus,
      input.thread ? JSON.stringify(input.thread) : existing.thread_json,
      now,
    );
    return {
      created: false,
      deduplicated: false,
      snapshot: this.getSnapshot()!,
    };
  }

  updateThread(thread: ChannelThreadRef): IncidentSessionSnapshot | null {
    this.ensureSchema();
    if (!this.#readMeta()) {
      return null;
    }
    this.#sql.exec(
      `UPDATE incident_meta SET thread_json = ?, updated_at = ? WHERE id = 1`,
      JSON.stringify(thread),
      this.#nowIso(),
    );
    return this.getSnapshot();
  }

  attachProposal(input: AttachProposalInput): IncidentSessionSnapshot | null {
    this.ensureSchema();
    if (!this.#readMeta()) {
      return null;
    }
    const now = this.#nowIso();
    this.#sql.exec(
      `UPDATE incident_meta
       SET status = 'awaiting_approval',
           active_proposal_json = ?,
           active_workflow_id = ?,
           updated_at = ?
       WHERE id = 1`,
      JSON.stringify(input.proposal),
      input.workflow_id,
      now,
    );
    this.#insertEventIfNew({
      event_id: `proposal:${input.proposal.proposal_id}`,
      kind: "proposal_attached",
      actor_id: "cloudwarden",
      payload: {
        proposal_id: input.proposal.proposal_id,
        action_kind: input.proposal.action_kind,
        workflow_id: input.workflow_id,
      },
      created_at: now,
    });
    return this.getSnapshot();
  }

  #matchesActiveProposal(meta: IncidentMetaRow, proposalId: string): boolean {
    if (meta.status !== "awaiting_approval" || !meta.active_proposal_json) {
      return false;
    }
    const active = JSON.parse(meta.active_proposal_json) as Proposal;
    return active.proposal_id === proposalId;
  }

  recordDecision(input: RecordDecisionInput): RecordDecisionResult {
    this.ensureSchema();
    const meta = this.#readMeta();
    if (!meta) {
      return {
        accepted: false,
        deduplicated: false,
        reason: "incident_not_found",
        snapshot: null,
      };
    }

    if (this.#hasEvent(input.event_id)) {
      return {
        accepted: true,
        deduplicated: true,
        snapshot: this.getSnapshot(),
      };
    }

    if (!this.#matchesActiveProposal(meta, input.proposal_id)) {
      return {
        accepted: false,
        deduplicated: false,
        reason: "no_matching_active_proposal",
        snapshot: this.getSnapshot(),
      };
    }

    const now = this.#nowIso();
    this.#insertEventIfNew({
      event_id: input.event_id,
      kind: "proposal_decision",
      actor_id: input.actor_id,
      payload: {
        proposal_id: input.proposal_id,
        decision: input.decision,
      },
      created_at: now,
    });
    this.#sql.exec(
      `UPDATE incident_meta SET updated_at = ? WHERE id = 1`,
      now,
    );
    return {
      accepted: true,
      deduplicated: false,
      snapshot: this.getSnapshot(),
    };
  }

  completeRemediation(
    input: CompleteRemediationInput,
  ): IncidentSessionSnapshot | null {
    this.ensureSchema();
    if (!this.#readMeta()) {
      return null;
    }
    const now = this.#nowIso();
    this.#sql.exec(
      `UPDATE incident_meta
       SET status = ?,
           active_proposal_json = NULL,
           active_workflow_id = NULL,
           updated_at = ?
       WHERE id = 1`,
      input.status,
      now,
    );
    this.#insertEventIfNew({
      event_id: input.event_id,
      kind: "remediation_completed",
      actor_id: input.actor_id,
      payload: {
        status: input.status,
        ...(input.result_url ? { result_url: input.result_url } : {}),
        ...(input.note ? { note: input.note } : {}),
      },
      created_at: now,
    });
    return this.getSnapshot();
  }

  recordMessage(
    input: RecordMessageInput,
  ): { readonly deduplicated: boolean; readonly snapshot: IncidentSessionSnapshot | null } {
    this.ensureSchema();
    if (!this.#readMeta()) {
      return { deduplicated: false, snapshot: null };
    }
    if (this.#hasEvent(input.event_id)) {
      return { deduplicated: true, snapshot: this.getSnapshot() };
    }
    const now = this.#nowIso();
    this.#insertEventIfNew({
      event_id: input.event_id,
      kind: "operator_message",
      actor_id: input.actor_id,
      payload: { text: input.text },
      created_at: now,
    });
    this.#sql.exec(`UPDATE incident_meta SET updated_at = ? WHERE id = 1`, now);
    return { deduplicated: false, snapshot: this.getSnapshot() };
  }

  #createIncidentWithFinding(input: IngestFindingInput): IngestFindingResult {
    const now = this.#nowIso();
    const thread = input.thread ?? DEFAULT_PENDING_THREAD;
    this.#sql.exec(
      `INSERT INTO incident_meta (
         id, incident_id, tenant_id, target_id, dedup_key, status,
         thread_json, active_proposal_json, active_workflow_id, opened_at, updated_at
       ) VALUES (1, ?, ?, ?, ?, 'open', ?, NULL, NULL, ?, ?)`,
      generateIncidentId(),
      input.tenant_id,
      input.finding.target_id,
      input.finding.dedup_key,
      JSON.stringify(thread),
      now,
      now,
    );
    this.#insertFinding(input.finding, now);
    return {
      created: true,
      deduplicated: false,
      snapshot: this.getSnapshot()!,
    };
  }

  #readMeta(): IncidentMetaRow | null {
    const rows = this.#sql
      .exec(`SELECT * FROM incident_meta WHERE id = 1`)
      .toArray();
    return (rows[0] as IncidentMetaRow | undefined) ?? null;
  }

  #readFindings(): readonly Finding[] {
    const rows = this.#sql
      .exec(
        `SELECT finding_id, payload_json FROM incident_findings ORDER BY ingested_at ASC`,
      )
      .toArray() as unknown as FindingRow[];
    return rows.map((row) => JSON.parse(row.payload_json) as Finding);
  }

  #readEvents(): readonly IncidentEventRecord[] {
    const rows = this.#sql
      .exec(
        `SELECT event_id, kind, actor_id, payload_json, created_at
         FROM incident_events
         ORDER BY created_at ASC`,
      )
      .toArray() as unknown as EventRow[];
    return rows.map((row) => ({
      event_id: row.event_id,
      kind: row.kind,
      actor_id: row.actor_id,
      payload: JSON.parse(row.payload_json) as Record<string, unknown>,
      created_at: row.created_at,
    }));
  }

  #hasFinding(findingId: string): boolean {
    const rows = this.#sql
      .exec(
        `SELECT finding_id FROM incident_findings WHERE finding_id = ?`,
        findingId,
      )
      .toArray();
    return rows.length > 0;
  }

  #hasEvent(eventId: string): boolean {
    const rows = this.#sql
      .exec(
        `SELECT event_id FROM incident_events WHERE event_id = ?`,
        eventId,
      )
      .toArray();
    return rows.length > 0;
  }

  #insertFinding(finding: Finding, now: string): void {
    this.#sql.exec(
      `INSERT INTO incident_findings (finding_id, payload_json, ingested_at)
       VALUES (?, ?, ?)`,
      finding.finding_id,
      JSON.stringify(finding),
      now,
    );
  }

  #insertEventIfNew(event: IncidentEventRecord): void {
    if (this.#hasEvent(event.event_id)) {
      return;
    }
    this.#sql.exec(
      `INSERT INTO incident_events (event_id, kind, actor_id, payload_json, created_at)
       VALUES (?, ?, ?, ?, ?)`,
      event.event_id,
      event.kind,
      event.actor_id,
      JSON.stringify(event.payload),
      event.created_at,
    );
  }
}
