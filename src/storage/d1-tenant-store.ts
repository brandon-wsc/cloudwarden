import type {
  ChannelKind,
  ConnectionProvider,
  TargetRegistryEntry,
  Tenant,
} from "../domain/types.js";
import type {
  OAuthStateProvider,
  OAuthStateRecord,
  SaveConnectionInput,
  TenantApprover,
  TenantConnectionSummary,
  TenantStore,
} from "../ports/tenant-store.js";
import {
  buildConnectionAad,
  decryptSecret,
  encryptSecret,
  generateRandomToken,
} from "../security/crypto.js";

const DEFAULT_OAUTH_STATE_TTL_SECONDS = 600;
const CURRENT_KEY_VERSION = 1;

interface ConnectionSummaryRow {
  readonly connection_id: string;
  readonly tenant_id: string;
  readonly provider: ConnectionProvider;
  readonly external_id: string;
  readonly display_label: string;
  readonly key_version: number;
  readonly metadata_json: string;
  readonly created_at: string;
  readonly updated_at: string;
}

function parseMetadata(json: string): Readonly<Record<string, string>> {
  try {
    const parsed = JSON.parse(json) as unknown;
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      return {};
    }
    const entries = Object.entries(parsed as Record<string, unknown>).filter(
      ([, v]) => typeof v === "string",
    ) as [string, string][];
    return Object.fromEntries(entries);
  } catch {
    return {};
  }
}

function toConnectionSummary(
  row: ConnectionSummaryRow,
): TenantConnectionSummary {
  return {
    connection_id: row.connection_id,
    tenant_id: row.tenant_id,
    provider: row.provider,
    external_id: row.external_id,
    display_label: row.display_label,
    key_version: row.key_version,
    metadata: parseMetadata(row.metadata_json),
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

function slugifyLogin(login: string, userId: string): string {
  const cleaned = login
    .toLowerCase()
    .replaceAll(/[^a-z0-9-]+/g, "-")
    .replaceAll(/^-+|-+$/g, "");
  return cleaned ? `${cleaned}-${userId}` : `tenant-${userId}`;
}

export class D1TenantStore implements TenantStore {
  readonly #db: D1Database;
  readonly #masterKeyB64: string;
  readonly #nowMs: () => number;

  constructor(
    db: D1Database,
    masterKeyB64: string,
    nowMs: () => number = () => Date.now(),
  ) {
    this.#db = db;
    this.#masterKeyB64 = masterKeyB64;
    this.#nowMs = nowMs;
  }

  #nowIso(): string {
    return new Date(this.#nowMs()).toISOString();
  }

  #nowSeconds(): number {
    return Math.floor(this.#nowMs() / 1000);
  }

  async upsertTenantByGithubOwner(input: {
    readonly github_user_id: string;
    readonly github_login: string;
    readonly display_name?: string;
  }): Promise<Tenant> {
    const now = this.#nowIso();
    const tenantId = `ten_${generateRandomToken(12)}`;
    const slug = slugifyLogin(input.github_login, input.github_user_id);
    const displayName = input.display_name?.trim() || input.github_login;

    const row = await this.#db
      .prepare(
        `INSERT INTO tenants (
           tenant_id, slug, display_name, owner_github_user_id, owner_github_login,
           ai_daily_budget_usd, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, 2.0, ?, ?)
         ON CONFLICT(owner_github_user_id) DO UPDATE SET
           owner_github_login = excluded.owner_github_login,
           updated_at = excluded.updated_at
         RETURNING *`,
      )
      .bind(
        tenantId,
        slug,
        displayName,
        input.github_user_id,
        input.github_login,
        now,
        now,
      )
      .first<Tenant>();

    if (!row) {
      throw new Error("Failed to upsert tenant");
    }
    return row;
  }

  async getTenant(tenantId: string): Promise<Tenant | null> {
    return this.#db
      .prepare("SELECT * FROM tenants WHERE tenant_id = ?")
      .bind(tenantId)
      .first<Tenant>();
  }

  async listTenants(): Promise<readonly Tenant[]> {
    const { results } = await this.#db
      .prepare("SELECT * FROM tenants ORDER BY created_at ASC")
      .all<Tenant>();
    return results;
  }

  async updateTenantAiBudget(
    tenantId: string,
    dailyBudgetUsd: number,
  ): Promise<void> {
    await this.#db
      .prepare(
        "UPDATE tenants SET ai_daily_budget_usd = ?, updated_at = ? WHERE tenant_id = ?",
      )
      .bind(dailyBudgetUsd, this.#nowIso(), tenantId)
      .run();
  }

  async incrementSessionVersion(tenantId: string): Promise<number> {
    const row = await this.#db
      .prepare(
        `UPDATE tenants
         SET session_version = session_version + 1, updated_at = ?
         WHERE tenant_id = ?
         RETURNING session_version`,
      )
      .bind(this.#nowIso(), tenantId)
      .first<{ readonly session_version: number }>();
    return row?.session_version ?? 0;
  }

  async saveConnection(
    tenantId: string,
    input: SaveConnectionInput,
  ): Promise<TenantConnectionSummary> {
    const now = this.#nowIso();
    const aad = buildConnectionAad(tenantId, input.provider, CURRENT_KEY_VERSION);
    const encrypted = await encryptSecret(
      input.secret_plaintext,
      this.#masterKeyB64,
      aad,
      CURRENT_KEY_VERSION,
    );
    const connectionId = `conn_${generateRandomToken(12)}`;
    const metadataJson = JSON.stringify(input.metadata ?? {});

    const row = await this.#db
      .prepare(
        `INSERT INTO tenant_connections (
           connection_id, tenant_id, provider, external_id, display_label,
           ciphertext_b64, iv_b64, key_version, metadata_json, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(tenant_id, provider, external_id) DO UPDATE SET
           display_label = excluded.display_label,
           ciphertext_b64 = excluded.ciphertext_b64,
           iv_b64 = excluded.iv_b64,
           key_version = excluded.key_version,
           metadata_json = excluded.metadata_json,
           updated_at = excluded.updated_at
         RETURNING *`,
      )
      .bind(
        connectionId,
        tenantId,
        input.provider,
        input.external_id,
        input.display_label,
        encrypted.ciphertextB64,
        encrypted.ivB64,
        encrypted.keyVersion,
        metadataJson,
        now,
        now,
      )
      .first<ConnectionSummaryRow>();

    if (!row) {
      throw new Error("Failed to save tenant connection");
    }
    return toConnectionSummary(row);
  }

  async listConnections(
    tenantId: string,
  ): Promise<readonly TenantConnectionSummary[]> {
    const { results } = await this.#db
      .prepare(
        `SELECT connection_id, tenant_id, provider, external_id, display_label,
                key_version, metadata_json, created_at, updated_at
         FROM tenant_connections
         WHERE tenant_id = ?
         ORDER BY provider ASC, created_at ASC`,
      )
      .bind(tenantId)
      .all<ConnectionSummaryRow>();
    return results.map(toConnectionSummary);
  }

  async getConnectionSecret(
    tenantId: string,
    provider: ConnectionProvider,
    externalId: string,
  ): Promise<string | null> {
    const row = await this.#db
      .prepare(
        `SELECT ciphertext_b64, iv_b64, key_version
         FROM tenant_connections
         WHERE tenant_id = ? AND provider = ? AND external_id = ?`,
      )
      .bind(tenantId, provider, externalId)
      .first<{
        readonly ciphertext_b64: string;
        readonly iv_b64: string;
        readonly key_version: number;
      }>();

    if (!row) {
      return null;
    }
    const aad = buildConnectionAad(tenantId, provider, row.key_version);
    return decryptSecret(
      {
        ciphertextB64: row.ciphertext_b64,
        ivB64: row.iv_b64,
        keyVersion: row.key_version,
      },
      this.#masterKeyB64,
      aad,
    );
  }

  async hasConnection(
    tenantId: string,
    provider: ConnectionProvider,
    externalId: string,
  ): Promise<boolean> {
    const row = await this.#db
      .prepare(
        `SELECT 1 AS ok
         FROM tenant_connections
         WHERE tenant_id = ? AND provider = ? AND external_id = ?
         LIMIT 1`,
      )
      .bind(tenantId, provider, externalId)
      .first<{ readonly ok: number }>();
    return row !== null;
  }

  async deleteConnection(
    tenantId: string,
    connectionId: string,
  ): Promise<boolean> {
    const result = await this.#db
      .prepare(
        "DELETE FROM tenant_connections WHERE tenant_id = ? AND connection_id = ?",
      )
      .bind(tenantId, connectionId)
      .run();
    return (result.meta.changes ?? 0) > 0;
  }

  async upsertTarget(
    tenantId: string,
    target: TargetRegistryEntry,
  ): Promise<TargetRegistryEntry> {
    const now = this.#nowIso();
    await this.#db
      .prepare(
        `INSERT INTO tenant_targets (
           tenant_id, target_id, github_repo, default_branch,
           cloudflare_account_id, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(tenant_id, target_id) DO UPDATE SET
           github_repo = excluded.github_repo,
           default_branch = excluded.default_branch,
           cloudflare_account_id = excluded.cloudflare_account_id,
           updated_at = excluded.updated_at`,
      )
      .bind(
        tenantId,
        target.target_id,
        target.github_repo,
        target.default_branch,
        target.cloudflare_account_id,
        now,
        now,
      )
      .run();
    return target;
  }

  async listTargets(tenantId: string): Promise<readonly TargetRegistryEntry[]> {
    const { results } = await this.#db
      .prepare(
        `SELECT target_id, github_repo, default_branch, cloudflare_account_id
         FROM tenant_targets
         WHERE tenant_id = ?
         ORDER BY target_id ASC`,
      )
      .bind(tenantId)
      .all<TargetRegistryEntry>();
    return results;
  }

  async deleteTarget(tenantId: string, targetId: string): Promise<boolean> {
    const result = await this.#db
      .prepare(
        "DELETE FROM tenant_targets WHERE tenant_id = ? AND target_id = ?",
      )
      .bind(tenantId, targetId)
      .run();
    return (result.meta.changes ?? 0) > 0;
  }

  async addApprover(
    tenantId: string,
    input: {
      readonly channel_kind: ChannelKind;
      readonly channel_user_id: string;
      readonly display_name?: string;
    },
  ): Promise<TenantApprover> {
    const now = this.#nowIso();
    const displayName = input.display_name?.trim() ?? "";
    await this.#db
      .prepare(
        `INSERT INTO tenant_approvers (
           tenant_id, channel_kind, channel_user_id, display_name, created_at
         ) VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(tenant_id, channel_kind, channel_user_id) DO UPDATE SET
           display_name = excluded.display_name`,
      )
      .bind(
        tenantId,
        input.channel_kind,
        input.channel_user_id,
        displayName,
        now,
      )
      .run();
    return {
      tenant_id: tenantId,
      channel_kind: input.channel_kind,
      channel_user_id: input.channel_user_id,
      display_name: displayName,
      created_at: now,
    };
  }

  async listApprovers(tenantId: string): Promise<readonly TenantApprover[]> {
    const { results } = await this.#db
      .prepare(
        `SELECT tenant_id, channel_kind, channel_user_id, display_name, created_at
         FROM tenant_approvers
         WHERE tenant_id = ?
         ORDER BY channel_kind ASC, channel_user_id ASC`,
      )
      .bind(tenantId)
      .all<TenantApprover>();
    return results;
  }

  async removeApprover(
    tenantId: string,
    channelKind: ChannelKind,
    channelUserId: string,
  ): Promise<boolean> {
    const result = await this.#db
      .prepare(
        `DELETE FROM tenant_approvers
         WHERE tenant_id = ? AND channel_kind = ? AND channel_user_id = ?`,
      )
      .bind(tenantId, channelKind, channelUserId)
      .run();
    return (result.meta.changes ?? 0) > 0;
  }

  async isChannelApproverByExternalId(
    provider: ConnectionProvider,
    externalId: string,
    channelKind: ChannelKind,
    channelUserId: string,
  ): Promise<boolean> {
    const row = await this.#db
      .prepare(
        `SELECT 1 AS ok
         FROM tenant_connections tc
         INNER JOIN tenant_approvers ta ON ta.tenant_id = tc.tenant_id
         WHERE tc.provider = ? AND tc.external_id = ?
           AND ta.channel_kind = ? AND ta.channel_user_id = ?
         LIMIT 1`,
      )
      .bind(provider, externalId, channelKind, channelUserId)
      .first<{ readonly ok: number }>();
    return row !== null;
  }

  async createOAuthState(input: {
    readonly provider: OAuthStateProvider;
    readonly tenant_id?: string | null;
    readonly redirect_to?: string;
    readonly ttl_seconds?: number;
  }): Promise<OAuthStateRecord> {
    const stateNonce = generateRandomToken(24);
    const expiresAt =
      this.#nowSeconds() +
      (input.ttl_seconds ?? DEFAULT_OAUTH_STATE_TTL_SECONDS);
    const redirectTo = input.redirect_to ?? "/app";
    const tenantId = input.tenant_id ?? null;

    await this.#db
      .prepare(
        `INSERT INTO oauth_states (
           state_nonce, provider, tenant_id, redirect_to, expires_at, created_at
         ) VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        stateNonce,
        input.provider,
        tenantId,
        redirectTo,
        expiresAt,
        this.#nowIso(),
      )
      .run();

    return {
      state_nonce: stateNonce,
      provider: input.provider,
      tenant_id: tenantId,
      redirect_to: redirectTo,
      expires_at: expiresAt,
    };
  }

  async consumeOAuthState(
    stateNonce: string,
    expectedProvider: OAuthStateProvider,
  ): Promise<OAuthStateRecord | null> {
    const nowSeconds = this.#nowSeconds();
    const row = await this.#db
      .prepare(
        `DELETE FROM oauth_states
         WHERE state_nonce = ? AND provider = ? AND expires_at > ?
         RETURNING state_nonce, provider, tenant_id, redirect_to, expires_at`,
      )
      .bind(stateNonce, expectedProvider, nowSeconds)
      .first<OAuthStateRecord>();
    return row ?? null;
  }

  async purgeExpiredOAuthStates(nowSeconds?: number): Promise<number> {
    const cutoff = nowSeconds ?? this.#nowSeconds();
    const result = await this.#db
      .prepare("DELETE FROM oauth_states WHERE expires_at <= ?")
      .bind(cutoff)
      .run();
    return result.meta.changes ?? 0;
  }

  async getAiDailySpend(tenantId: string, spendDate: string): Promise<number> {
    const row = await this.#db
      .prepare(
        `SELECT usd_spent FROM ai_daily_spend
         WHERE tenant_id = ? AND spend_date = ?`,
      )
      .bind(tenantId, spendDate)
      .first<{ readonly usd_spent: number }>();
    return row?.usd_spent ?? 0;
  }

  async getGlobalAiDailySpend(spendDate: string): Promise<number> {
    const row = await this.#db
      .prepare(
        `SELECT COALESCE(SUM(usd_spent), 0) AS total_usd
         FROM ai_daily_spend
         WHERE spend_date = ?`,
      )
      .bind(spendDate)
      .first<{ readonly total_usd: number }>();
    return row?.total_usd ?? 0;
  }

  async recordAiDailySpend(
    tenantId: string,
    spendDate: string,
    deltaUsd: number,
  ): Promise<number> {
    const row = await this.#db
      .prepare(
        `INSERT INTO ai_daily_spend (tenant_id, spend_date, usd_spent, updated_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(tenant_id, spend_date) DO UPDATE SET
           usd_spent = ai_daily_spend.usd_spent + excluded.usd_spent,
           updated_at = excluded.updated_at
         RETURNING usd_spent`,
      )
      .bind(tenantId, spendDate, deltaUsd, this.#nowIso())
      .first<{ readonly usd_spent: number }>();
    return row?.usd_spent ?? deltaUsd;
  }
}
