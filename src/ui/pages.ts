import type { TargetRegistryEntry, Tenant } from "../domain/types.js";
import { buildCloudflareReadOnlyTokenDeepLink } from "../onboarding/cloudflare-token.js";
import type {
  TenantApprover,
  TenantConnectionSummary,
} from "../ports/tenant-store.js";

export interface LoginPageModel {
  readonly githubOAuthConfigured: boolean;
}

export interface AppPageModel {
  readonly tenant: Tenant;
  readonly connections: readonly TenantConnectionSummary[];
  readonly targets: readonly TargetRegistryEntry[];
  readonly approvers: readonly TenantApprover[];
  readonly csrfToken: string;
  readonly notice: string | null;
  readonly error: string | null;
  readonly githubAppConfigured: boolean;
  readonly slackConfigured: boolean;
  readonly telegramConfigured: boolean;
}

export function escapeHtml(input: string): string {
  return input
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

const BASE_STYLES = `
  :root { color-scheme: light dark; font-family: system-ui, -apple-system, sans-serif; }
  body { margin: 0; padding: 2rem 1rem; background: #0b1020; color: #e6ebf5; line-height: 1.5; }
  main { max-width: 920px; margin: 0 auto; }
  header { display: flex; justify-content: space-between; align-items: center; gap: 1rem; margin-bottom: 1.5rem; }
  h1, h2, h3 { margin: 0 0 0.5rem; }
  .muted { color: #9aa7c2; font-size: 0.92rem; }
  .card { background: #141c33; border: 1px solid #263354; border-radius: 10px; padding: 1.25rem; margin-bottom: 1.25rem; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 1rem; }
  .btn { display: inline-block; padding: 0.55rem 0.95rem; border-radius: 6px; border: 1px solid #3c548a; background: #2649a6; color: #fff; text-decoration: none; font-weight: 600; cursor: pointer; font-size: 0.9rem; }
  .btn-secondary { background: #1e2a4a; color: #dbe5ff; }
  .btn-danger { background: #7f1d1d; border-color: #991b1b; }
  .banner { padding: 0.75rem 1rem; border-radius: 8px; margin-bottom: 1rem; font-size: 0.92rem; word-break: break-word; }
  .banner-notice { background: #0f3d2e; border: 1px solid #1f7a5c; color: #c9f7e5; }
  .banner-error { background: #4a151b; border: 1px solid #9b2c2c; color: #fed7d7; }
  form.inline { display: inline; }
  label { display: block; font-size: 0.85rem; color: #b7c3db; margin-bottom: 0.25rem; }
  input, select { width: 100%; box-sizing: border-box; padding: 0.48rem 0.6rem; border-radius: 6px; border: 1px solid #33436b; background: #0d1428; color: #e6ebf5; margin-bottom: 0.7rem; }
  table { width: 100%; border-collapse: collapse; font-size: 0.9rem; margin-bottom: 1rem; }
  th, td { text-align: left; padding: 0.5rem 0.4rem; border-bottom: 1px solid #24304f; }
  code { background: #0d1428; padding: 0.12rem 0.35rem; border-radius: 4px; font-size: 0.85rem; }
`;

function renderDocument(title: string, body: string): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${escapeHtml(title)}</title>
  <style>${BASE_STYLES}</style>
</head>
<body>
  <main>${body}</main>
</body>
</html>`;
}

export function renderLoginPage(model: LoginPageModel): string {
  const cta = model.githubOAuthConfigured
    ? `<a class="btn" href="/auth/github/start">Sign in with GitHub</a>`
    : `<p class="banner banner-error">GitHub OAuth is not configured on this instance yet.</p>`;

  return renderDocument(
    "CloudWarden — Onboarding",
    `
    <section class="card">
      <h1>CloudWarden</h1>
      <p class="muted">Cloudflare-native FinOps &amp; AIOps control plane. GitOps-only remediations gated on human approval in Slack, Google Chat, or Telegram.</p>
      <p class="muted">This Lite UI is strictly for Tenant onboarding and connection settings. Incident investigation and approvals happen in your ChatOps channel or via <code>/mcp</code>.</p>
      <div style="margin-top: 1.25rem;">${cta}</div>
    </section>
    `,
  );
}

function renderBanners(notice: string | null, error: string | null): string {
  const parts: string[] = [];
  if (notice) {
    parts.push(`<div class="banner banner-notice">${escapeHtml(notice)}</div>`);
  }
  if (error) {
    parts.push(`<div class="banner banner-error">${escapeHtml(error)}</div>`);
  }
  return parts.join("");
}

function renderConnectionsTable(
  connections: readonly TenantConnectionSummary[],
  csrfToken: string,
): string {
  if (connections.length === 0) {
    return `<p class="muted">No connections yet. Connect GitHub App, a read-only Cloudflare API Token, and at least one ChatOps channel below.</p>`;
  }
  const rows = connections
    .map(
      (c) => `<tr>
        <td><code>${escapeHtml(c.provider)}</code></td>
        <td>${escapeHtml(c.display_label)}</td>
        <td><code>${escapeHtml(c.external_id)}</code></td>
        <td>v${c.key_version} (AES-GCM)</td>
        <td>
          <form class="inline" method="post" action="/app/connections/delete">
            <input type="hidden" name="_csrf" value="${escapeHtml(csrfToken)}" />
            <input type="hidden" name="connection_id" value="${escapeHtml(c.connection_id)}" />
            <button class="btn btn-danger" type="submit">Remove</button>
          </form>
        </td>
      </tr>`,
    )
    .join("");
  return `<table>
    <thead><tr><th>Provider</th><th>Label</th><th>External ID</th><th>Encryption</th><th></th></tr></thead>
    <tbody>${rows}</tbody>
  </table>`;
}

function renderTargetsTable(
  targets: readonly TargetRegistryEntry[],
  csrfToken: string,
): string {
  if (targets.length === 0) {
    return `<p class="muted">No monitored Targets registered yet.</p>`;
  }
  const rows = targets
    .map(
      (t) => `<tr>
        <td><code>${escapeHtml(t.target_id)}</code></td>
        <td><code>${escapeHtml(t.github_repo)}</code></td>
        <td><code>${escapeHtml(t.default_branch)}</code></td>
        <td><code>${escapeHtml(t.cloudflare_account_id)}</code></td>
        <td>
          <form class="inline" method="post" action="/app/targets/delete">
            <input type="hidden" name="_csrf" value="${escapeHtml(csrfToken)}" />
            <input type="hidden" name="target_id" value="${escapeHtml(t.target_id)}" />
            <button class="btn btn-danger" type="submit">Remove</button>
          </form>
        </td>
      </tr>`,
    )
    .join("");
  return `<table>
    <thead><tr><th>Target ID</th><th>GitHub Repo</th><th>Branch</th><th>CF Account</th><th></th></tr></thead>
    <tbody>${rows}</tbody>
  </table>`;
}

function renderApproversTable(
  approvers: readonly TenantApprover[],
  csrfToken: string,
): string {
  if (approvers.length === 0) {
    return `<p class="muted">No approvers configured. Proposals cannot be approved until at least one allowlisted approver is added.</p>`;
  }
  const rows = approvers
    .map(
      (a) => `<tr>
        <td><code>${escapeHtml(a.channel_kind)}</code></td>
        <td><code>${escapeHtml(a.channel_user_id)}</code></td>
        <td>${escapeHtml(a.display_name || "-")}</td>
        <td>
          <form class="inline" method="post" action="/app/approvers/delete">
            <input type="hidden" name="_csrf" value="${escapeHtml(csrfToken)}" />
            <input type="hidden" name="channel_kind" value="${escapeHtml(a.channel_kind)}" />
            <input type="hidden" name="channel_user_id" value="${escapeHtml(a.channel_user_id)}" />
            <button class="btn btn-danger" type="submit">Remove</button>
          </form>
        </td>
      </tr>`,
    )
    .join("");
  return `<table>
    <thead><tr><th>Channel</th><th>User ID</th><th>Name</th><th></th></tr></thead>
    <tbody>${rows}</tbody>
  </table>`;
}

function renderOnboardingCards(model: AppPageModel): string {
  const cfLink = buildCloudflareReadOnlyTokenDeepLink();
  const githubBtn = model.githubAppConfigured
    ? `<a class="btn" href="/onboarding/github-app/start">Install GitHub App</a>`
    : `<span class="muted">GitHub App not configured</span>`;
  const slackBtn = model.slackConfigured
    ? `<a class="btn" href="/onboarding/slack/start">Add to Slack</a>`
    : `<span class="muted">Slack OAuth not configured</span>`;
  const telegramForm = model.telegramConfigured
    ? `<form method="post" action="/onboarding/telegram/start">
         <input type="hidden" name="_csrf" value="${escapeHtml(model.csrfToken)}" />
         <button class="btn btn-secondary" type="submit">Generate Telegram /start Link</button>
       </form>`
    : `<span class="muted">Telegram bot not configured</span>`;

  return `<div class="grid">
    <div class="card">
      <h3>1. GitHub App</h3>
      <p class="muted">Pulls <code>cloudwarden.json</code> and opens approved Draft PRs or Issues.</p>
      ${githubBtn}
    </div>
    <div class="card">
      <h3>2. ChatOps Channels</h3>
      <p class="muted">Receive Findings and approve Proposals in Slack or Telegram.</p>
      <div style="display:flex; flex-direction:column; gap:0.6rem;">
        <div>${slackBtn}</div>
        <div>${telegramForm}</div>
      </div>
    </div>
    <div class="card">
      <h3>3. Cloudflare Telemetry (Read-Only)</h3>
      <p class="muted">Create a least-privilege User or Account-owned token with read-only permissions (including API Tokens Read). Any non-allowlisted scope is rejected fail-closed.</p>
      <p><a class="btn btn-secondary" href="${escapeHtml(cfLink)}" target="_blank" rel="noopener noreferrer">Open Read-Only Token Template</a></p>
      <form method="post" action="/onboarding/cloudflare/token">
        <input type="hidden" name="_csrf" value="${escapeHtml(model.csrfToken)}" />
        <label for="cf_acct">Cloudflare Account ID</label>
        <input id="cf_acct" name="cloudflare_account_id" required />
        <label for="cf_token">Read-Only API Token</label>
        <input id="cf_token" name="api_token" type="password" required />
        <button class="btn" type="submit">Verify &amp; Save Encrypted</button>
      </form>
    </div>
  </div>`;
}

export function renderAppPage(model: AppPageModel): string {
  const csrf = escapeHtml(model.csrfToken);
  return renderDocument(
    `CloudWarden — ${model.tenant.display_name}`,
    `
    <header>
      <div>
        <h1>CloudWarden Settings</h1>
        <div class="muted">Tenant <code>${escapeHtml(model.tenant.slug)}</code> · Signed in as <code>@${escapeHtml(model.tenant.owner_github_login)}</code></div>
      </div>
      <form class="inline" method="post" action="/auth/logout">
        <input type="hidden" name="_csrf" value="${csrf}" />
        <button class="btn btn-secondary" type="submit">Sign out</button>
      </form>
    </header>

    ${renderBanners(model.notice, model.error)}

    <section class="card">
      <h2>Active Connections</h2>
      ${renderConnectionsTable(model.connections, model.csrfToken)}
    </section>

    ${renderOnboardingCards(model)}

    <section class="card">
      <h2>Monitored Targets</h2>
      ${renderTargetsTable(model.targets, model.csrfToken)}
      <form method="post" action="/app/targets">
        <input type="hidden" name="_csrf" value="${csrf}" />
        <div class="grid">
          <div>
            <label for="t_id">Target ID</label>
            <input id="t_id" name="target_id" placeholder="cardex" required />
          </div>
          <div>
            <label for="t_repo">GitHub Repo (owner/repo)</label>
            <input id="t_repo" name="github_repo" placeholder="org/repo" required />
          </div>
          <div>
            <label for="t_branch">Default Branch</label>
            <input id="t_branch" name="default_branch" value="main" required />
          </div>
          <div>
            <label for="t_acct">Cloudflare Account ID</label>
            <input id="t_acct" name="cloudflare_account_id" required />
          </div>
        </div>
        <button class="btn" type="submit">Save Target</button>
      </form>
    </section>

    <section class="card">
      <h2>Approver Allowlist</h2>
      <p class="muted">Only these ChatOps user IDs may approve GitOps Proposals for this Tenant.</p>
      ${renderApproversTable(model.approvers, model.csrfToken)}
      <form method="post" action="/app/approvers">
        <input type="hidden" name="_csrf" value="${csrf}" />
        <div class="grid">
          <div>
            <label for="a_chan">Channel</label>
            <select id="a_chan" name="channel_kind">
              <option value="slack">slack</option>
              <option value="google_chat">google_chat</option>
              <option value="telegram">telegram</option>
            </select>
          </div>
          <div>
            <label for="a_uid">Channel User ID</label>
            <input id="a_uid" name="channel_user_id" placeholder="U01234567" required />
          </div>
          <div>
            <label for="a_name">Display Name (optional)</label>
            <input id="a_name" name="display_name" placeholder="On-call SRE" />
          </div>
        </div>
        <button class="btn" type="submit">Add Approver</button>
      </form>
    </section>

    <section class="card">
      <h2>AI Gateway Daily Budget Cap</h2>
      <p class="muted">Per-Tenant circuit breaker (ADR 0004 &amp; 0005). When reached, CloudWarden degrades to deterministic Findings without LLM calls.</p>
      <form method="post" action="/app/settings/budget">
        <input type="hidden" name="_csrf" value="${csrf}" />
        <label for="budget_usd">Daily Cap (USD)</label>
        <input id="budget_usd" name="ai_daily_budget_usd" type="number" step="0.25" min="0" max="500" value="${model.tenant.ai_daily_budget_usd.toFixed(2)}" required />
        <button class="btn" type="submit">Update Budget Cap</button>
      </form>
    </section>
    `,
  );
}
