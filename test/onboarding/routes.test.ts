import { describe, expect, it } from "vitest";
import type {
  ChannelKind,
  ConnectionProvider,
  TargetRegistryEntry,
  Tenant,
} from "../../src/domain/types.js";
import type { Env } from "../../src/env.js";
import type { OAuthHttpClient } from "../../src/onboarding/oauth-client.js";
import { handleOnboardingRequest } from "../../src/onboarding/routes.js";
import type {
  OAuthStateProvider,
  OAuthStateRecord,
  SaveConnectionInput,
  TenantApprover,
  TenantConnectionSummary,
  TenantStore,
} from "../../src/ports/tenant-store.js";
import {
  buildConnectionAad,
  decryptSecret,
  encodeBase64,
  encryptSecret,
  generateRandomToken,
} from "../../src/security/crypto.js";
import {
  createSessionToken,
  deriveCsrfToken,
  SESSION_COOKIE_NAME,
} from "../../src/security/session.js";

const MASTER_KEY = encodeBase64(new Uint8Array(32).fill(11));
const SESSION_SECRET = "x".repeat(40);

class MemoryTenantStore implements TenantStore {
  readonly tenants = new Map<string, Tenant>();
  readonly connections = new Map<
    string,
    { summary: TenantConnectionSummary; ciphertextB64: string; ivB64: string }
  >();
  readonly targets = new Map<string, TargetRegistryEntry>();
  readonly approvers = new Map<string, TenantApprover>();
  readonly states = new Map<string, OAuthStateRecord>();
  readonly spend = new Map<string, number>();

  async upsertTenantByGithubOwner(input: {
    readonly github_user_id: string;
    readonly github_login: string;
    readonly display_name?: string;
  }): Promise<Tenant> {
    for (const existing of this.tenants.values()) {
      if (existing.owner_github_user_id === input.github_user_id) {
        return existing;
      }
    }
    const now = new Date().toISOString();
    const tenant: Tenant = {
      tenant_id: `ten_${input.github_user_id}`,
      slug: `${input.github_login}-${input.github_user_id}`,
      display_name: input.display_name ?? input.github_login,
      owner_github_user_id: input.github_user_id,
      owner_github_login: input.github_login,
      ai_daily_budget_usd: 2.0,
      created_at: now,
      updated_at: now,
    };
    this.tenants.set(tenant.tenant_id, tenant);
    return tenant;
  }

  async getTenant(tenantId: string): Promise<Tenant | null> {
    return this.tenants.get(tenantId) ?? null;
  }

  async listTenants(): Promise<readonly Tenant[]> {
    return [...this.tenants.values()];
  }

  async updateTenantAiBudget(
    tenantId: string,
    dailyBudgetUsd: number,
  ): Promise<void> {
    const existing = this.tenants.get(tenantId);
    if (existing) {
      this.tenants.set(tenantId, {
        ...existing,
        ai_daily_budget_usd: dailyBudgetUsd,
      });
    }
  }

  async saveConnection(
    tenantId: string,
    input: SaveConnectionInput,
  ): Promise<TenantConnectionSummary> {
    const aad = buildConnectionAad(tenantId, input.provider, 1);
    const enc = await encryptSecret(input.secret_plaintext, MASTER_KEY, aad, 1);
    const id = `conn_${tenantId}_${input.provider}_${input.external_id}`;
    const now = new Date().toISOString();
    const summary: TenantConnectionSummary = {
      connection_id: id,
      tenant_id: tenantId,
      provider: input.provider,
      external_id: input.external_id,
      display_label: input.display_label,
      key_version: 1,
      metadata: input.metadata ?? {},
      created_at: now,
      updated_at: now,
    };
    this.connections.set(id, {
      summary,
      ciphertextB64: enc.ciphertextB64,
      ivB64: enc.ivB64,
    });
    return summary;
  }

  async listConnections(
    tenantId: string,
  ): Promise<readonly TenantConnectionSummary[]> {
    return [...this.connections.values()]
      .filter((c) => c.summary.tenant_id === tenantId)
      .map((c) => c.summary);
  }

  async getConnectionSecret(
    tenantId: string,
    provider: ConnectionProvider,
    externalId: string,
  ): Promise<string | null> {
    const entry = [...this.connections.values()].find(
      (c) =>
        c.summary.tenant_id === tenantId &&
        c.summary.provider === provider &&
        c.summary.external_id === externalId,
    );
    if (!entry) return null;
    const aad = buildConnectionAad(tenantId, provider, entry.summary.key_version);
    return decryptSecret(
      {
        ciphertextB64: entry.ciphertextB64,
        ivB64: entry.ivB64,
        keyVersion: entry.summary.key_version,
      },
      MASTER_KEY,
      aad,
    );
  }

  async deleteConnection(
    tenantId: string,
    connectionId: string,
  ): Promise<boolean> {
    const entry = this.connections.get(connectionId);
    if (!entry || entry.summary.tenant_id !== tenantId) return false;
    return this.connections.delete(connectionId);
  }

  async upsertTarget(
    tenantId: string,
    target: TargetRegistryEntry,
  ): Promise<TargetRegistryEntry> {
    this.targets.set(`${tenantId}:${target.target_id}`, target);
    return target;
  }

  async listTargets(tenantId: string): Promise<readonly TargetRegistryEntry[]> {
    return [...this.targets.entries()]
      .filter(([k]) => k.startsWith(`${tenantId}:`))
      .map(([, v]) => v);
  }

  async deleteTarget(tenantId: string, targetId: string): Promise<boolean> {
    return this.targets.delete(`${tenantId}:${targetId}`);
  }

  async addApprover(
    tenantId: string,
    input: {
      readonly channel_kind: ChannelKind;
      readonly channel_user_id: string;
      readonly display_name?: string;
    },
  ): Promise<TenantApprover> {
    const record: TenantApprover = {
      tenant_id: tenantId,
      channel_kind: input.channel_kind,
      channel_user_id: input.channel_user_id,
      display_name: input.display_name ?? "",
      created_at: new Date().toISOString(),
    };
    this.approvers.set(
      `${tenantId}:${input.channel_kind}:${input.channel_user_id}`,
      record,
    );
    return record;
  }

  async listApprovers(tenantId: string): Promise<readonly TenantApprover[]> {
    return [...this.approvers.values()].filter((a) => a.tenant_id === tenantId);
  }

  async removeApprover(
    tenantId: string,
    channelKind: ChannelKind,
    channelUserId: string,
  ): Promise<boolean> {
    return this.approvers.delete(`${tenantId}:${channelKind}:${channelUserId}`);
  }

  async createOAuthState(input: {
    readonly provider: OAuthStateProvider;
    readonly tenant_id?: string | null;
    readonly redirect_to?: string;
    readonly ttl_seconds?: number;
  }): Promise<OAuthStateRecord> {
    const rec: OAuthStateRecord = {
      state_nonce: generateRandomToken(16),
      provider: input.provider,
      tenant_id: input.tenant_id ?? null,
      redirect_to: input.redirect_to ?? "/app",
      expires_at: 9_999_999_999,
    };
    this.states.set(rec.state_nonce, rec);
    return rec;
  }

  async consumeOAuthState(
    stateNonce: string,
    expectedProvider: OAuthStateProvider,
  ): Promise<OAuthStateRecord | null> {
    const rec = this.states.get(stateNonce);
    if (!rec || rec.provider !== expectedProvider) return null;
    this.states.delete(stateNonce);
    return rec;
  }

  async getAiDailySpend(tenantId: string, spendDate: string): Promise<number> {
    return this.spend.get(`${tenantId}:${spendDate}`) ?? 0;
  }

  async getGlobalAiDailySpend(spendDate: string): Promise<number> {
    let total = 0;
    for (const [key, value] of this.spend.entries()) {
      if (key.endsWith(`:${spendDate}`)) {
        total += value;
      }
    }
    return total;
  }

  async recordAiDailySpend(
    tenantId: string,
    spendDate: string,
    deltaUsd: number,
  ): Promise<number> {
    const key = `${tenantId}:${spendDate}`;
    const next = (this.spend.get(key) ?? 0) + deltaUsd;
    this.spend.set(key, next);
    return next;
  }
}

function makeEnv(overrides: Partial<Env> = {}): Env {
  return {
    INCIDENT_SESSION: {} as DurableObjectNamespace,
    REMEDIATION_WORKFLOW: {} as Workflow,
    ENCRYPTION_MASTER_KEY: MASTER_KEY,
    SESSION_SIGNING_SECRET: SESSION_SECRET,
    APP_BASE_URL: "https://cloudwarden.example.com",
    GITHUB_OAUTH_CLIENT_ID: "gh_client",
    GITHUB_OAUTH_CLIENT_SECRET: "gh_secret",
    GITHUB_APP_SLUG: "cloudwarden-app",
    SLACK_CLIENT_ID: "slack_client",
    SLACK_CLIENT_SECRET: "slack_secret",
    TELEGRAM_BOT_USERNAME: "cloudwarden_bot",
    ...overrides,
  };
}

function makeMockOAuthClient(
  overrides: Partial<OAuthHttpClient> = {},
): OAuthHttpClient {
  return {
    exchangeGithubCode: async () => ({ access_token: "gho_test" }),
    fetchGithubUser: async () => ({
      id: "1001",
      login: "brandon-wsc",
      name: "Brandon",
    }),
    listUserGithubInstallations: async () => ["9001"],
    exchangeSlackCode: async () => ({
      access_token: "xoxb-slack-secret",
      team_id: "T0123",
      team_name: "Acme Ops",
      bot_user_id: "U_BOT",
      scope: "chat:write",
    }),
    verifyCloudflareToken: async () => ({
      ok: true,
      tokenId: "cf_tok_1",
      permissionNames: ["Account Analytics Read"],
    }),
    ...overrides,
  };
}

describe("Onboarding routes & Lite Web UI", () => {
  it("fails closed when unauthenticated or unconfigured", async () => {
    const store = new MemoryTenantStore();
    const env = makeEnv();

    const getApp = await handleOnboardingRequest(
      new Request("https://cloudwarden.example.com/app"),
      env,
      { store },
    );
    expect(getApp?.status).toBe(302);
    expect(getApp?.headers.get("location")).toBe("/login");

    const postTarget = await handleOnboardingRequest(
      new Request("https://cloudwarden.example.com/app/targets", {
        method: "POST",
      }),
      env,
      { store },
    );
    expect(postTarget?.status).toBe(401);

    const unconfigured = await handleOnboardingRequest(
      new Request("https://cloudwarden.example.com/app"),
      makeEnv({ SESSION_SIGNING_SECRET: undefined }),
      { store },
    );
    expect(unconfigured?.status).toBe(503);
  });

  it("completes GitHub OAuth login and blocks OAuth state replay", async () => {
    const store = new MemoryTenantStore();
    const env = makeEnv();
    const oauthClient = makeMockOAuthClient();

    const startRes = await handleOnboardingRequest(
      new Request("https://cloudwarden.example.com/auth/github/start"),
      env,
      { store, oauthClient },
    );
    expect(startRes?.status).toBe(302);
    const redirectUrl = new URL(startRes!.headers.get("location")!);
    const state = redirectUrl.searchParams.get("state")!;
    expect(state).toBeTruthy();

    const callbackReq = new Request(
      `https://cloudwarden.example.com/auth/github/callback?code=abc&state=${state}`,
    );
    const cbRes = await handleOnboardingRequest(callbackReq, env, {
      store,
      oauthClient,
      nowSeconds: () => 1000,
    });
    expect(cbRes?.status).toBe(302);
    expect(cbRes?.headers.get("location")).toBe("/app");
    const cookie = cbRes?.headers.get("set-cookie") ?? "";
    expect(cookie).toContain(`${SESSION_COOKIE_NAME}=`);
    expect(cookie).toContain("HttpOnly");
    expect(cookie).toContain("Secure");

    // Replaying the consumed state must fail closed with 400
    const replayRes = await handleOnboardingRequest(callbackReq, env, {
      store,
      oauthClient,
      nowSeconds: () => 1000,
    });
    expect(replayRes?.status).toBe(400);
  });

  it("enforces CSRF, rejects write-scoped CF tokens, and never leaks secrets into Lite UI", async () => {
    const store = new MemoryTenantStore();
    const tenant = await store.upsertTenantByGithubOwner({
      github_user_id: "1001",
      github_login: "brandon-wsc",
    });
    const env = makeEnv();
    const sessionToken = await createSessionToken(
      {
        tenant_id: tenant.tenant_id,
        github_user_id: "1001",
        github_login: "brandon-wsc",
        exp: 999999,
      },
      SESSION_SECRET,
    );
    const csrf = await deriveCsrfToken(sessionToken, SESSION_SECRET);
    const cookieHeader = `${SESSION_COOKIE_NAME}=${sessionToken}`;

    // Missing CSRF -> 403
    const badCsrfForm = new FormData();
    badCsrfForm.set("cloudflare_account_id", "acct_123456");
    badCsrfForm.set("api_token", "cf-secret-read-only-123456");
    const badCsrfRes = await handleOnboardingRequest(
      new Request("https://cloudwarden.example.com/onboarding/cloudflare/token", {
        method: "POST",
        headers: { cookie: cookieHeader },
        body: badCsrfForm,
      }),
      env,
      { store, oauthClient: makeMockOAuthClient(), nowSeconds: () => 1000 },
    );
    expect(badCsrfRes?.status).toBe(403);

    // Write-scoped token -> 400
    const writeForm = new FormData();
    writeForm.set("_csrf", csrf);
    writeForm.set("cloudflare_account_id", "acct_123456");
    writeForm.set("api_token", "cf-secret-write-123456");
    const writeRes = await handleOnboardingRequest(
      new Request("https://cloudwarden.example.com/onboarding/cloudflare/token", {
        method: "POST",
        headers: { cookie: cookieHeader },
        body: writeForm,
      }),
      env,
      {
        store,
        oauthClient: makeMockOAuthClient({
          verifyCloudflareToken: async () => ({
            ok: false,
            code: "write_scope_rejected",
            message: "Write scope rejected",
          }),
        }),
        nowSeconds: () => 1000,
      },
    );
    expect(writeRes?.status).toBe(400);

    // Valid read-only token -> 302 & stored encrypted, never rendered in /app HTML
    const okForm = new FormData();
    okForm.set("_csrf", csrf);
    okForm.set("cloudflare_account_id", "acct_123456");
    okForm.set("api_token", "cf-secret-read-only-123456");
    const okRes = await handleOnboardingRequest(
      new Request("https://cloudwarden.example.com/onboarding/cloudflare/token", {
        method: "POST",
        headers: { cookie: cookieHeader },
        body: okForm,
      }),
      env,
      { store, oauthClient: makeMockOAuthClient(), nowSeconds: () => 1000 },
    );
    expect(okRes?.status).toBe(302);
    expect(
      await store.getConnectionSecret(tenant.tenant_id, "cloudflare", "acct_123456"),
    ).toBe("cf-secret-read-only-123456");

    const appRes = await handleOnboardingRequest(
      new Request(
        "https://cloudwarden.example.com/app?notice=%3Cscript%3Ealert(1)%3C/script%3E",
        { headers: { cookie: cookieHeader } },
      ),
      env,
      { store, nowSeconds: () => 1000 },
    );
    const html = await appRes!.text();
    expect(appRes?.status).toBe(200);
    expect(html).not.toContain("cf-secret-read-only-123456");
    expect(html).not.toContain("<script>");
    expect(html).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
  });

  it("isolates OAuth states and connections across tenants", async () => {
    const store = new MemoryTenantStore();
    const tenantA = await store.upsertTenantByGithubOwner({
      github_user_id: "1",
      github_login: "alice",
    });
    const tenantB = await store.upsertTenantByGithubOwner({
      github_user_id: "2",
      github_login: "bob",
    });
    const connA = await store.saveConnection(tenantA.tenant_id, {
      provider: "slack",
      external_id: "T_ALICE",
      display_label: "Alice Slack",
      secret_plaintext: "xoxb-alice",
    });
    const stateA = await store.createOAuthState({
      provider: "slack",
      tenant_id: tenantA.tenant_id,
    });

    const env = makeEnv();
    const tokenB = await createSessionToken(
      {
        tenant_id: tenantB.tenant_id,
        github_user_id: "2",
        github_login: "bob",
        exp: 999999,
      },
      SESSION_SECRET,
    );
    const csrfB = await deriveCsrfToken(tokenB, SESSION_SECRET);

    // Tenant B tries to hijack Tenant A's Slack OAuth state -> 400
    const hijackRes = await handleOnboardingRequest(
      new Request(
        `https://cloudwarden.example.com/onboarding/slack/callback?code=c&state=${stateA.state_nonce}`,
        { headers: { cookie: `${SESSION_COOKIE_NAME}=${tokenB}` } },
      ),
      env,
      { store, oauthClient: makeMockOAuthClient(), nowSeconds: () => 1000 },
    );
    expect(hijackRes?.status).toBe(400);

    // Tenant B tries to delete Tenant A's connection -> Tenant A's connection remains intact
    const delForm = new FormData();
    delForm.set("_csrf", csrfB);
    delForm.set("connection_id", connA.connection_id);
    await handleOnboardingRequest(
      new Request("https://cloudwarden.example.com/app/connections/delete", {
        method: "POST",
        headers: { cookie: `${SESSION_COOKIE_NAME}=${tokenB}` },
        body: delForm,
      }),
      env,
      { store, nowSeconds: () => 1000 },
    );
    expect(await store.listConnections(tenantA.tenant_id)).toHaveLength(1);
  });

  it("blocks cross-tenant GitHub App installation hijacking and malformed POST bodies without 500s", async () => {
    const store = new MemoryTenantStore();
    const tenantB = await store.upsertTenantByGithubOwner({
      github_user_id: "2",
      github_login: "bob",
    });
    const stateB = await store.createOAuthState({
      provider: "github_app",
      tenant_id: tenantB.tenant_id,
    });
    const tokenB = await createSessionToken(
      {
        tenant_id: tenantB.tenant_id,
        github_user_id: "2",
        github_login: "bob",
        exp: 999999,
      },
      SESSION_SECRET,
    );
    const env = makeEnv();

    // Tenant B attempts to bind victim installation_id 9999 (not in listUserGithubInstallations) -> 403
    const hijackInstallRes = await handleOnboardingRequest(
      new Request(
        `https://cloudwarden.example.com/onboarding/github-app/callback?installation_id=9999&code=gh_code&state=${stateB.state_nonce}`,
        { headers: { cookie: `${SESSION_COOKIE_NAME}=${tokenB}` } },
      ),
      env,
      {
        store,
        oauthClient: makeMockOAuthClient({
          listUserGithubInstallations: async () => ["9001"],
        }),
        nowSeconds: () => 1000,
      },
    );
    expect(hijackInstallRes?.status).toBe(403);
    expect(await store.listConnections(tenantB.tenant_id)).toHaveLength(0);

    // Malformed non-form POST body returns controlled 400 (never 500)
    const badBodyRes = await handleOnboardingRequest(
      new Request("https://cloudwarden.example.com/app/targets", {
        method: "POST",
        headers: {
          cookie: `${SESSION_COOKIE_NAME}=${tokenB}`,
          "content-type": "application/json",
        },
        body: "{not-form-data}",
      }),
      env,
      { store, nowSeconds: () => 1000 },
    );
    expect(badBodyRes?.status).toBe(400);

    // Failed upstream OAuth exchange returns controlled 400 (never 500)
    const loginState = await store.createOAuthState({
      provider: "github_login",
    });
    const failedExchangeRes = await handleOnboardingRequest(
      new Request(
        `https://cloudwarden.example.com/auth/github/callback?code=bad&state=${loginState.state_nonce}`,
      ),
      env,
      {
        store,
        oauthClient: makeMockOAuthClient({
          exchangeGithubCode: async () => {
            throw new Error("bad_verification_code");
          },
        }),
        nowSeconds: () => 1000,
      },
    );
    expect(failedExchangeRes?.status).toBe(400);
  });
});
