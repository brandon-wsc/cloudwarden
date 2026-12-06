-- Multi-tenant storage schema for CloudWarden (ADR 0005).
-- All provider secrets in tenant_connections are encrypted at rest with AES-256-GCM
-- using AAD bound to (tenant_id, provider, key_version).

CREATE TABLE IF NOT EXISTS tenants (
  tenant_id TEXT PRIMARY KEY,
  slug TEXT NOT NULL UNIQUE,
  display_name TEXT NOT NULL,
  owner_github_user_id TEXT NOT NULL UNIQUE,
  owner_github_login TEXT NOT NULL,
  ai_daily_budget_usd REAL NOT NULL DEFAULT 2.0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tenant_connections (
  connection_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
  provider TEXT NOT NULL CHECK (provider IN ('github', 'slack', 'google_chat', 'telegram', 'cloudflare')),
  external_id TEXT NOT NULL,
  display_label TEXT NOT NULL,
  ciphertext_b64 TEXT NOT NULL,
  iv_b64 TEXT NOT NULL,
  key_version INTEGER NOT NULL DEFAULT 1,
  metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(tenant_id, provider, external_id)
);

CREATE INDEX IF NOT EXISTS idx_tenant_connections_tenant
  ON tenant_connections(tenant_id, provider);

CREATE TABLE IF NOT EXISTS tenant_targets (
  tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
  target_id TEXT NOT NULL,
  github_repo TEXT NOT NULL,
  default_branch TEXT NOT NULL DEFAULT 'main',
  cloudflare_account_id TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, target_id)
);

CREATE TABLE IF NOT EXISTS tenant_approvers (
  tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
  channel_kind TEXT NOT NULL,
  channel_user_id TEXT NOT NULL,
  display_name TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, channel_kind, channel_user_id)
);

CREATE TABLE IF NOT EXISTS oauth_states (
  state_nonce TEXT PRIMARY KEY,
  provider TEXT NOT NULL CHECK (provider IN ('github_login', 'github_app', 'slack', 'telegram')),
  tenant_id TEXT REFERENCES tenants(tenant_id) ON DELETE CASCADE,
  redirect_to TEXT NOT NULL DEFAULT '/app',
  expires_at INTEGER NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_oauth_states_expires
  ON oauth_states(expires_at);

CREATE TABLE IF NOT EXISTS ai_daily_spend (
  tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
  spend_date TEXT NOT NULL,
  usd_spent REAL NOT NULL DEFAULT 0.0,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, spend_date)
);
