import type {
  ChannelKind,
  ConnectionProvider,
  TargetRegistryEntry,
  Tenant,
} from "../domain/types.js";

export type OAuthStateProvider =
  | "github_login"
  | "github_app"
  | "slack"
  | "telegram";

export interface OAuthStateRecord {
  readonly state_nonce: string;
  readonly provider: OAuthStateProvider;
  readonly tenant_id: string | null;
  readonly redirect_to: string;
  readonly expires_at: number;
}

export interface TenantConnectionSummary {
  readonly connection_id: string;
  readonly tenant_id: string;
  readonly provider: ConnectionProvider;
  readonly external_id: string;
  readonly display_label: string;
  readonly key_version: number;
  readonly metadata: Readonly<Record<string, string>>;
  readonly created_at: string;
  readonly updated_at: string;
}

export interface SaveConnectionInput {
  readonly provider: ConnectionProvider;
  readonly external_id: string;
  readonly display_label: string;
  readonly secret_plaintext: string;
  readonly metadata?: Readonly<Record<string, string>>;
}

export interface TenantApprover {
  readonly tenant_id: string;
  readonly channel_kind: ChannelKind;
  readonly channel_user_id: string;
  readonly display_name: string;
  readonly created_at: string;
}

export interface TenantStore {
  upsertTenantByGithubOwner(input: {
    readonly github_user_id: string;
    readonly github_login: string;
    readonly display_name?: string;
  }): Promise<Tenant>;

  getTenant(tenantId: string): Promise<Tenant | null>;

  listTenants(): Promise<readonly Tenant[]>;

  updateTenantAiBudget(tenantId: string, dailyBudgetUsd: number): Promise<void>;

  incrementSessionVersion(tenantId: string): Promise<number>;

  saveConnection(
    tenantId: string,
    input: SaveConnectionInput,
  ): Promise<TenantConnectionSummary>;

  listConnections(tenantId: string): Promise<readonly TenantConnectionSummary[]>;

  getConnectionSecret(
    tenantId: string,
    provider: ConnectionProvider,
    externalId: string,
  ): Promise<string | null>;

  hasConnection(
    tenantId: string,
    provider: ConnectionProvider,
    externalId: string,
  ): Promise<boolean>;

  deleteConnection(tenantId: string, connectionId: string): Promise<boolean>;

  upsertTarget(
    tenantId: string,
    target: TargetRegistryEntry,
  ): Promise<TargetRegistryEntry>;

  listTargets(tenantId: string): Promise<readonly TargetRegistryEntry[]>;

  deleteTarget(tenantId: string, targetId: string): Promise<boolean>;

  addApprover(
    tenantId: string,
    input: {
      readonly channel_kind: ChannelKind;
      readonly channel_user_id: string;
      readonly display_name?: string;
    },
  ): Promise<TenantApprover>;

  listApprovers(tenantId: string): Promise<readonly TenantApprover[]>;

  removeApprover(
    tenantId: string,
    channelKind: ChannelKind,
    channelUserId: string,
  ): Promise<boolean>;

  isChannelApproverByExternalId(
    provider: ConnectionProvider,
    externalId: string,
    channelKind: ChannelKind,
    channelUserId: string,
  ): Promise<boolean>;

  createOAuthState(input: {
    readonly provider: OAuthStateProvider;
    readonly tenant_id?: string | null;
    readonly redirect_to?: string;
    readonly ttl_seconds?: number;
  }): Promise<OAuthStateRecord>;

  consumeOAuthState(
    stateNonce: string,
    expectedProvider: OAuthStateProvider,
  ): Promise<OAuthStateRecord | null>;

  purgeExpiredOAuthStates(nowSeconds?: number): Promise<number>;

  getAiDailySpend(tenantId: string, spendDate: string): Promise<number>;

  getGlobalAiDailySpend(spendDate: string): Promise<number>;

  recordAiDailySpend(
    tenantId: string,
    spendDate: string,
    deltaUsd: number,
  ): Promise<number>;
}
