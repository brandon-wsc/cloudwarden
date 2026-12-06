import { z } from "zod";
import type { Env } from "../env.js";
import type { TenantStore } from "../ports/tenant-store.js";
import { resolveBaseUrl } from "../security/base-url.js";
import { generateRandomToken } from "../security/crypto.js";
import {
  buildClearOAuthStateCookieHeader,
  buildClearSessionCookieHeader,
  buildOAuthStateSetCookieHeader,
  buildSessionSetCookieHeader,
  createSessionToken,
  createSignedOAuthState,
  deriveCsrfToken,
  OAUTH_STATE_COOKIE_NAME,
  OAUTH_STATE_TTL_SECONDS,
  readCookieValue,
  readSessionCookie,
  SESSION_TTL_SECONDS,
  verifyCsrfToken,
  verifySessionToken,
  verifySignedOAuthState,
  type SessionPayload,
} from "../security/session.js";
import { D1TenantStore } from "../storage/d1-tenant-store.js";
import { renderAppPage, renderLoginPage } from "../ui/pages.js";
import {
  DefaultOAuthHttpClient,
  type OAuthHttpClient,
} from "./oauth-client.js";

export interface OnboardingDeps {
  readonly store?: TenantStore;
  readonly oauthClient?: OAuthHttpClient;
  readonly nowSeconds?: () => number;
}

interface AuthContext {
  readonly session: SessionPayload;
  readonly sessionToken: string;
  readonly secret: string;
  readonly store: TenantStore;
}

const TargetFormSchema = z.strictObject({
  target_id: z.string().regex(/^[a-z0-9][a-z0-9_-]{0,63}$/),
  github_repo: z.string().regex(/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/),
  default_branch: z.string().min(1).max(128).default("main"),
  cloudflare_account_id: z.string().min(4).max(64),
});

const ApproverFormSchema = z.strictObject({
  channel_kind: z.enum(["slack", "google_chat", "telegram"]),
  channel_user_id: z.string().min(1).max(128),
  display_name: z.string().max(128).default(""),
});

const CloudflareTokenFormSchema = z.strictObject({
  cloudflare_account_id: z.string().min(4).max(64),
  api_token: z.string().min(16).max(512),
  display_label: z.string().max(128).default("Cloudflare Read-Only"),
});

const BudgetFormSchema = z.strictObject({
  ai_daily_budget_usd: z.coerce.number().finite().min(0).max(500),
});

const SLACK_BOT_SCOPES = [
  "chat:write",
  "app_mentions:read",
  "channels:history",
  "groups:history",
  "im:history",
].join(",");

function baseUrlNotConfiguredResponse(): Response {
  return Response.json(
    { error: "app_base_url_not_configured" },
    { status: 503 },
  );
}

function redirectClearingSession(request: Request, env: Env): Response {
  const baseUrl = resolveBaseUrl(request, env);
  if (!baseUrl) {
    return baseUrlNotConfiguredResponse();
  }
  return redirect("/login", {
    "set-cookie": buildClearSessionCookieHeader(isHttpsUrl(baseUrl)),
  });
}

function isHttpsUrl(url: string): boolean {
  return url.startsWith("https://");
}

function sanitizeRedirectPath(candidate: string | null | undefined): string {
  if (
    !candidate ||
    !candidate.startsWith("/") ||
    candidate.startsWith("//") ||
    candidate.startsWith("/\\")
  ) {
    return "/app";
  }
  return candidate;
}

function redirect(location: string, headers?: HeadersInit): Response {
  const responseHeaders = new Headers(headers);
  responseHeaders.set("location", location);
  return new Response(null, { status: 302, headers: responseHeaders });
}

function htmlResponse(html: string, status = 200): Response {
  return new Response(html, {
    status,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "x-frame-options": "DENY",
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
      "content-security-policy":
        "default-src 'none'; base-uri 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
    },
  });
}

function resolveStore(env: Env, deps: OnboardingDeps): TenantStore | null {
  if (deps.store) {
    return deps.store;
  }
  if (!env.DB || !env.ENCRYPTION_MASTER_KEY) {
    return null;
  }
  return new D1TenantStore(env.DB, env.ENCRYPTION_MASTER_KEY);
}

function resolveOAuthClient(deps: OnboardingDeps): OAuthHttpClient {
  return deps.oauthClient ?? new DefaultOAuthHttpClient();
}

function prefersJson(request: Request): boolean {
  const accept = request.headers.get("accept") ?? "";
  return accept.includes("application/json");
}

function getNowSeconds(deps: OnboardingDeps): number {
  return deps.nowSeconds ? deps.nowSeconds() : Math.floor(Date.now() / 1000);
}

function formField(form: FormData, key: string, fallback = ""): string {
  const raw = form.get(key);
  const value = typeof raw === "string" ? raw.trim() : "";
  return value || fallback;
}

function unauthenticatedResponse(request: Request): Response {
  const isHtmlGet = request.method === "GET" && !prefersJson(request);
  return isHtmlGet
    ? redirect("/login")
    : Response.json({ error: "unauthorized" }, { status: 401 });
}

async function loadActiveSession(
  request: Request,
  store: TenantStore,
  secret: string,
  nowSeconds: number,
): Promise<{ readonly session: SessionPayload; readonly sessionToken: string } | null> {
  const sessionToken = readSessionCookie(request);
  if (!sessionToken) {
    return null;
  }
  const session = await verifySessionToken(sessionToken, secret, nowSeconds);
  if (!session) {
    return null;
  }
  const tenant = await store.getTenant(session.tenant_id);
  return tenant && tenant.session_version === session.sv
    ? { session, sessionToken }
    : null;
}

async function requireAuth(
  request: Request,
  env: Env,
  deps: OnboardingDeps,
): Promise<
  | { readonly ok: true; readonly auth: AuthContext }
  | { readonly ok: false; readonly response: Response }
> {
  const store = resolveStore(env, deps);
  const secret = env.SESSION_SIGNING_SECRET;
  if (!store || !secret) {
    return {
      ok: false,
      response: Response.json(
        { error: "multi_tenant_store_not_configured" },
        { status: 503 },
      ),
    };
  }
  const active = await loadActiveSession(
    request,
    store,
    secret,
    getNowSeconds(deps),
  );
  if (!active) {
    return { ok: false, response: unauthenticatedResponse(request) };
  }
  return { ok: true, auth: { ...active, secret, store } };
}

async function safeReadFormData(request: Request): Promise<FormData | null> {
  try {
    return await request.formData();
  } catch {
    return null;
  }
}

async function requireAuthForm(
  request: Request,
  env: Env,
  deps: OnboardingDeps,
): Promise<
  | { readonly ok: true; readonly auth: AuthContext; readonly form: FormData }
  | { readonly ok: false; readonly response: Response }
> {
  const authResult = await requireAuth(request, env, deps);
  if (!authResult.ok) {
    return authResult;
  }
  const form = await safeReadFormData(request);
  if (!form) {
    return {
      ok: false,
      response: Response.json({ error: "invalid_form_body" }, { status: 400 }),
    };
  }
  const valid = await verifyCsrfToken(
    authResult.auth.sessionToken,
    formField(form, "_csrf"),
    authResult.auth.secret,
  );
  if (!valid) {
    return {
      ok: false,
      response: Response.json({ error: "invalid_csrf_token" }, { status: 403 }),
    };
  }
  return { ok: true, auth: authResult.auth, form };
}

function redirectWithNotice(kind: "notice" | "error", message: string): Response {
  const params = new URLSearchParams({ [kind]: message });
  return redirect(`/app?${params.toString()}`);
}

async function handleGithubStart(
  request: Request,
  env: Env,
  deps: OnboardingDeps,
): Promise<Response> {
  if (
    !env.GITHUB_OAUTH_CLIENT_ID ||
    !env.SESSION_SIGNING_SECRET ||
    env.SESSION_SIGNING_SECRET.length < 32
  ) {
    return Response.json(
      { error: "github_oauth_not_configured" },
      { status: 503 },
    );
  }
  const baseUrl = resolveBaseUrl(request, env);
  if (!baseUrl) {
    return baseUrlNotConfiguredResponse();
  }
  const nonce = generateRandomToken(24);
  const signedState = await createSignedOAuthState(
    {
      nonce,
      provider: "github_login",
      redirect_to: "/app",
      exp: getNowSeconds(deps) + OAUTH_STATE_TTL_SECONDS,
    },
    env.SESSION_SIGNING_SECRET,
  );
  const params = new URLSearchParams({
    client_id: env.GITHUB_OAUTH_CLIENT_ID,
    redirect_uri: `${baseUrl}/auth/github/callback`,
    scope: "read:user",
    state: nonce,
  });
  return redirect(
    `https://github.com/login/oauth/authorize?${params.toString()}`,
    {
      "set-cookie": buildOAuthStateSetCookieHeader(
        signedState,
        OAUTH_STATE_TTL_SECONDS,
        isHttpsUrl(baseUrl),
      ),
    },
  );
}

function resolveGithubOAuthConfig(env: Env, deps: OnboardingDeps) {
  const store = resolveStore(env, deps);
  const clientId = env.GITHUB_OAUTH_CLIENT_ID;
  const clientSecret = env.GITHUB_OAUTH_CLIENT_SECRET;
  const sessionSecret = env.SESSION_SIGNING_SECRET;
  if (
    !store ||
    !clientId ||
    !clientSecret ||
    !sessionSecret ||
    sessionSecret.length < 32
  ) {
    return null;
  }
  return { store, clientId, clientSecret, sessionSecret };
}

async function exchangeGithubLoginUser(
  client: OAuthHttpClient,
  input: {
    readonly clientId: string;
    readonly clientSecret: string;
    readonly code: string;
    readonly redirectUri: string;
  },
) {
  try {
    const token = await client.exchangeGithubCode(input);
    return await client.fetchGithubUser(token.access_token);
  } catch {
    return null;
  }
}

function readQuery(url: URL, key: string): string {
  return url.searchParams.get(key) ?? "";
}

async function verifyGithubLoginState(
  request: Request,
  url: URL,
  sessionSecret: string,
  nowSeconds: number,
) {
  const cookieToken = readCookieValue(request, OAUTH_STATE_COOKIE_NAME);
  const queryState = readQuery(url, "state");
  if (!cookieToken || !queryState) {
    return null;
  }
  const payload = await verifySignedOAuthState(
    cookieToken,
    "github_login",
    sessionSecret,
    nowSeconds,
  );
  return payload && payload.nonce === queryState ? payload : null;
}

async function handleGithubCallback(
  request: Request,
  env: Env,
  deps: OnboardingDeps,
): Promise<Response> {
  const cfg = resolveGithubOAuthConfig(env, deps);
  if (!cfg) {
    return Response.json(
      { error: "github_oauth_not_configured" },
      { status: 503 },
    );
  }
  const baseUrl = resolveBaseUrl(request, env);
  if (!baseUrl) {
    return baseUrlNotConfiguredResponse();
  }
  const url = new URL(request.url);
  const code = readQuery(url, "code");
  const nowSeconds = getNowSeconds(deps);
  const statePayload = await verifyGithubLoginState(
    request,
    url,
    cfg.sessionSecret,
    nowSeconds,
  );
  if (!code || !statePayload) {
    return Response.json({ error: "invalid_oauth_state" }, { status: 400 });
  }

  const user = await exchangeGithubLoginUser(resolveOAuthClient(deps), {
    clientId: cfg.clientId,
    clientSecret: cfg.clientSecret,
    code,
    redirectUri: `${baseUrl}/auth/github/callback`,
  });
  if (!user) {
    return Response.json({ error: "oauth_exchange_failed" }, { status: 400 });
  }

  const tenant = await cfg.store.upsertTenantByGithubOwner({
    github_user_id: user.id,
    github_login: user.login,
    display_name: user.name,
  });

  const sessionToken = await createSessionToken(
    {
      tenant_id: tenant.tenant_id,
      github_user_id: user.id,
      github_login: user.login,
      sv: tenant.session_version,
      exp: nowSeconds + SESSION_TTL_SECONDS,
    },
    cfg.sessionSecret,
  );
  const secure = isHttpsUrl(baseUrl);
  const headers = new Headers();
  headers.append(
    "set-cookie",
    buildSessionSetCookieHeader(sessionToken, SESSION_TTL_SECONDS, secure),
  );
  headers.append("set-cookie", buildClearOAuthStateCookieHeader(secure));
  return redirect(sanitizeRedirectPath(statePayload.redirect_to), headers);
}

async function handleLogout(
  request: Request,
  env: Env,
  deps: OnboardingDeps,
): Promise<Response> {
  const check = await requireAuthForm(request, env, deps);
  if (!check.ok) {
    return check.response;
  }
  await check.auth.store.incrementSessionVersion(check.auth.session.tenant_id);
  return redirectClearingSession(request, env);
}

async function handleGithubAppStart(
  request: Request,
  env: Env,
  deps: OnboardingDeps,
): Promise<Response> {
  const authResult = await requireAuth(request, env, deps);
  if (!authResult.ok) {
    return authResult.response;
  }
  if (!env.GITHUB_APP_SLUG) {
    return redirectWithNotice("error", "GitHub App slug is not configured.");
  }
  const state = await authResult.auth.store.createOAuthState({
    provider: "github_app",
    tenant_id: authResult.auth.session.tenant_id,
  });
  const params = new URLSearchParams({ state: state.state_nonce });
  return redirect(
    `https://github.com/apps/${encodeURIComponent(env.GITHUB_APP_SLUG)}/installations/new?${params.toString()}`,
  );
}

async function consumeTenantOAuthState(
  auth: AuthContext,
  url: URL,
  provider: "github_app" | "slack",
): Promise<boolean> {
  const stateNonce = url.searchParams.get("state") ?? "";
  const consumed = await auth.store.consumeOAuthState(stateNonce, provider);
  return Boolean(consumed && consumed.tenant_id === auth.session.tenant_id);
}

const INSTALLATION_ID_PATTERN = /^\d+$/;

async function verifyGithubInstallationAccess(
  client: OAuthHttpClient,
  input: {
    readonly clientId: string;
    readonly clientSecret: string;
    readonly code: string;
    readonly redirectUri: string;
    readonly installationId: string;
  },
): Promise<"ok" | "exchange_failed" | "not_authorized"> {
  try {
    const token = await client.exchangeGithubCode(input);
    const installations = await client.listUserGithubInstallations(
      token.access_token,
    );
    return installations.includes(input.installationId)
      ? "ok"
      : "not_authorized";
  } catch {
    return "exchange_failed";
  }
}

function githubAccessErrorResponse(
  access: "exchange_failed" | "not_authorized",
): Response {
  const isAuthz = access === "not_authorized";
  return Response.json(
    {
      error: isAuthz ? "installation_not_authorized" : "oauth_exchange_failed",
    },
    { status: isAuthz ? 403 : 400 },
  );
}

async function parseGithubAppCallback(
  auth: AuthContext,
  url: URL,
): Promise<{ readonly installationId: string; readonly code: string } | null> {
  const installationId = readQuery(url, "installation_id");
  const code = readQuery(url, "code");
  const stateOk = await consumeTenantOAuthState(auth, url, "github_app");
  const valid =
    INSTALLATION_ID_PATTERN.test(installationId) && Boolean(code) && stateOk;
  return valid ? { installationId, code } : null;
}

async function handleGithubAppCallback(
  request: Request,
  env: Env,
  deps: OnboardingDeps,
): Promise<Response> {
  const authResult = await requireAuth(request, env, deps);
  if (!authResult.ok) {
    return authResult.response;
  }
  const cfg = resolveGithubOAuthConfig(env, deps);
  if (!cfg) {
    return Response.json(
      { error: "github_oauth_not_configured" },
      { status: 503 },
    );
  }
  const baseUrl = resolveBaseUrl(request, env);
  if (!baseUrl) {
    return baseUrlNotConfiguredResponse();
  }
  const params = await parseGithubAppCallback(
    authResult.auth,
    new URL(request.url),
  );
  if (!params) {
    return Response.json({ error: "invalid_oauth_state" }, { status: 400 });
  }
  const access = await verifyGithubInstallationAccess(
    resolveOAuthClient(deps),
    {
      clientId: cfg.clientId,
      clientSecret: cfg.clientSecret,
      code: params.code,
      redirectUri: `${baseUrl}/onboarding/github-app/callback`,
      installationId: params.installationId,
    },
  );
  if (access !== "ok") {
    return githubAccessErrorResponse(access);
  }
  await authResult.auth.store.saveConnection(authResult.auth.session.tenant_id, {
    provider: "github",
    external_id: params.installationId,
    display_label: `GitHub App Installation #${params.installationId}`,
    secret_plaintext: JSON.stringify({ installation_id: params.installationId }),
    metadata: { installation_id: params.installationId },
  });
  return redirectWithNotice(
    "notice",
    `Connected GitHub App installation #${params.installationId}.`,
  );
}

async function handleSlackStart(
  request: Request,
  env: Env,
  deps: OnboardingDeps,
): Promise<Response> {
  const authResult = await requireAuth(request, env, deps);
  if (!authResult.ok) {
    return authResult.response;
  }
  if (!env.SLACK_CLIENT_ID) {
    return redirectWithNotice("error", "Slack OAuth is not configured.");
  }
  const baseUrl = resolveBaseUrl(request, env);
  if (!baseUrl) {
    return baseUrlNotConfiguredResponse();
  }
  const state = await authResult.auth.store.createOAuthState({
    provider: "slack",
    tenant_id: authResult.auth.session.tenant_id,
  });
  const redirectUri = `${baseUrl}/onboarding/slack/callback`;
  const params = new URLSearchParams({
    client_id: env.SLACK_CLIENT_ID,
    scope: SLACK_BOT_SCOPES,
    redirect_uri: redirectUri,
    state: state.state_nonce,
  });
  return redirect(`https://slack.com/oauth/v2/authorize?${params.toString()}`);
}

function resolveSlackCreds(env: Env) {
  if (!env.SLACK_CLIENT_ID || !env.SLACK_CLIENT_SECRET) {
    return null;
  }
  return {
    clientId: env.SLACK_CLIENT_ID,
    clientSecret: env.SLACK_CLIENT_SECRET,
  };
}

async function safeExchangeSlackCode(
  client: OAuthHttpClient,
  input: {
    readonly clientId: string;
    readonly clientSecret: string;
    readonly code: string;
    readonly redirectUri: string;
  },
) {
  try {
    return await client.exchangeSlackCode(input);
  } catch {
    return null;
  }
}

async function parseSlackCallbackCode(
  auth: AuthContext,
  url: URL,
): Promise<string | null> {
  const code = readQuery(url, "code");
  const stateOk = await consumeTenantOAuthState(auth, url, "slack");
  return code && stateOk ? code : null;
}

function resolveSlackCallbackConfig(request: Request, env: Env) {
  const creds = resolveSlackCreds(env);
  if (!creds) {
    return {
      ok: false as const,
      response: Response.json(
        { error: "slack_oauth_not_configured" },
        { status: 503 },
      ),
    };
  }
  const baseUrl = resolveBaseUrl(request, env);
  if (!baseUrl) {
    return { ok: false as const, response: baseUrlNotConfiguredResponse() };
  }
  return { ok: true as const, creds, baseUrl };
}

async function handleSlackCallback(
  request: Request,
  env: Env,
  deps: OnboardingDeps,
): Promise<Response> {
  const authResult = await requireAuth(request, env, deps);
  if (!authResult.ok) {
    return authResult.response;
  }
  const cfg = resolveSlackCallbackConfig(request, env);
  if (!cfg.ok) {
    return cfg.response;
  }
  const code = await parseSlackCallbackCode(
    authResult.auth,
    new URL(request.url),
  );
  if (!code) {
    return Response.json({ error: "invalid_oauth_state" }, { status: 400 });
  }
  const slack = await safeExchangeSlackCode(resolveOAuthClient(deps), {
    ...cfg.creds,
    code,
    redirectUri: `${cfg.baseUrl}/onboarding/slack/callback`,
  });
  if (!slack) {
    return Response.json({ error: "oauth_exchange_failed" }, { status: 400 });
  }
  await authResult.auth.store.saveConnection(authResult.auth.session.tenant_id, {
    provider: "slack",
    external_id: slack.team_id,
    display_label: `Slack: ${slack.team_name}`,
    secret_plaintext: slack.access_token,
    metadata: {
      team_id: slack.team_id,
      team_name: slack.team_name,
      bot_user_id: slack.bot_user_id,
      scope: slack.scope,
    },
  });
  return redirectWithNotice(
    "notice",
    `Connected Slack workspace ${slack.team_name}.`,
  );
}

async function handleTelegramStart(
  request: Request,
  env: Env,
  deps: OnboardingDeps,
): Promise<Response> {
  const check = await requireAuthForm(request, env, deps);
  if (!check.ok) {
    return check.response;
  }
  if (!env.TELEGRAM_BOT_USERNAME) {
    return redirectWithNotice(
      "error",
      "Telegram bot username is not configured.",
    );
  }
  const state = await check.auth.store.createOAuthState({
    provider: "telegram",
    tenant_id: check.auth.session.tenant_id,
  });
  const deepLink = `https://t.me/${encodeURIComponent(env.TELEGRAM_BOT_USERNAME)}?start=${encodeURIComponent(state.state_nonce)}`;
  return redirectWithNotice(
    "notice",
    `Open Telegram and press Start within 10 minutes: ${deepLink}`,
  );
}

async function handleCloudflareToken(
  request: Request,
  env: Env,
  deps: OnboardingDeps,
): Promise<Response> {
  const check = await requireAuthForm(request, env, deps);
  if (!check.ok) {
    return check.response;
  }
  const parsed = CloudflareTokenFormSchema.safeParse({
    cloudflare_account_id: formField(check.form, "cloudflare_account_id"),
    api_token: formField(check.form, "api_token"),
    display_label: formField(
      check.form,
      "display_label",
      "Cloudflare Read-Only",
    ),
  });
  if (!parsed.success) {
    return Response.json(
      { error: "invalid_cloudflare_token_form" },
      { status: 400 },
    );
  }
  const verified = await resolveOAuthClient(deps).verifyCloudflareToken(
    parsed.data.api_token,
    parsed.data.cloudflare_account_id,
  );
  if (!verified.ok) {
    return Response.json(
      { error: verified.code, message: verified.message },
      { status: 400 },
    );
  }
  await check.auth.store.saveConnection(check.auth.session.tenant_id, {
    provider: "cloudflare",
    external_id: parsed.data.cloudflare_account_id,
    display_label: parsed.data.display_label,
    secret_plaintext: parsed.data.api_token,
    metadata: {
      token_id: verified.tokenId,
      permissions: verified.permissionNames.join(", "),
    },
  });
  return redirectWithNotice(
    "notice",
    `Verified and encrypted read-only Cloudflare token for account ${parsed.data.cloudflare_account_id}.`,
  );
}

async function handleAddTarget(
  request: Request,
  env: Env,
  deps: OnboardingDeps,
): Promise<Response> {
  const check = await requireAuthForm(request, env, deps);
  if (!check.ok) {
    return check.response;
  }
  const parsed = TargetFormSchema.safeParse({
    target_id: formField(check.form, "target_id"),
    github_repo: formField(check.form, "github_repo"),
    default_branch: formField(check.form, "default_branch", "main"),
    cloudflare_account_id: formField(check.form, "cloudflare_account_id"),
  });
  if (!parsed.success) {
    return Response.json({ error: "invalid_target_input" }, { status: 400 });
  }
  const hasCfConnection = await check.auth.store.hasConnection(
    check.auth.session.tenant_id,
    "cloudflare",
    parsed.data.cloudflare_account_id,
  );
  if (!hasCfConnection) {
    return Response.json(
      { error: "cloudflare_connection_required" },
      { status: 400 },
    );
  }
  await check.auth.store.upsertTarget(check.auth.session.tenant_id, parsed.data);
  return redirectWithNotice("notice", `Saved target ${parsed.data.target_id}.`);
}

async function handleDeleteTarget(
  request: Request,
  env: Env,
  deps: OnboardingDeps,
): Promise<Response> {
  const check = await requireAuthForm(request, env, deps);
  if (!check.ok) {
    return check.response;
  }
  const targetId = formField(check.form, "target_id");
  if (!targetId) {
    return Response.json({ error: "missing_target_id" }, { status: 400 });
  }
  await check.auth.store.deleteTarget(check.auth.session.tenant_id, targetId);
  return redirectWithNotice("notice", `Removed target ${targetId}.`);
}

async function handleAddApprover(
  request: Request,
  env: Env,
  deps: OnboardingDeps,
): Promise<Response> {
  const check = await requireAuthForm(request, env, deps);
  if (!check.ok) {
    return check.response;
  }
  const parsed = ApproverFormSchema.safeParse({
    channel_kind: formField(check.form, "channel_kind"),
    channel_user_id: formField(check.form, "channel_user_id"),
    display_name: formField(check.form, "display_name"),
  });
  if (!parsed.success) {
    return Response.json({ error: "invalid_approver_input" }, { status: 400 });
  }
  await check.auth.store.addApprover(check.auth.session.tenant_id, parsed.data);
  await check.auth.store.incrementSessionVersion(check.auth.session.tenant_id);
  return redirectWithNotice(
    "notice",
    `Added approver ${parsed.data.channel_user_id}.`,
  );
}

async function handleDeleteApprover(
  request: Request,
  env: Env,
  deps: OnboardingDeps,
): Promise<Response> {
  const check = await requireAuthForm(request, env, deps);
  if (!check.ok) {
    return check.response;
  }
  const channelKind = formField(check.form, "channel_kind");
  const userId = formField(check.form, "channel_user_id");
  if (!channelKind || !userId) {
    return Response.json({ error: "missing_approver_fields" }, { status: 400 });
  }
  await check.auth.store.removeApprover(
    check.auth.session.tenant_id,
    channelKind,
    userId,
  );
  await check.auth.store.incrementSessionVersion(check.auth.session.tenant_id);
  return redirectWithNotice("notice", `Removed approver ${userId}.`);
}

async function handleDeleteConnection(
  request: Request,
  env: Env,
  deps: OnboardingDeps,
): Promise<Response> {
  const check = await requireAuthForm(request, env, deps);
  if (!check.ok) {
    return check.response;
  }
  const connectionId = formField(check.form, "connection_id");
  if (!connectionId) {
    return Response.json({ error: "missing_connection_id" }, { status: 400 });
  }
  await check.auth.store.deleteConnection(
    check.auth.session.tenant_id,
    connectionId,
  );
  return redirectWithNotice("notice", "Removed connection.");
}

async function handleUpdateBudget(
  request: Request,
  env: Env,
  deps: OnboardingDeps,
): Promise<Response> {
  const check = await requireAuthForm(request, env, deps);
  if (!check.ok) {
    return check.response;
  }
  const parsed = BudgetFormSchema.safeParse({
    ai_daily_budget_usd: check.form.get("ai_daily_budget_usd"),
  });
  if (!parsed.success) {
    return Response.json({ error: "invalid_budget_amount" }, { status: 400 });
  }
  await check.auth.store.updateTenantAiBudget(
    check.auth.session.tenant_id,
    parsed.data.ai_daily_budget_usd,
  );
  return redirectWithNotice(
    "notice",
    `Updated daily AI budget cap to $${parsed.data.ai_daily_budget_usd.toFixed(2)}.`,
  );
}

async function handleAppDashboard(
  request: Request,
  env: Env,
  deps: OnboardingDeps,
): Promise<Response> {
  const authResult = await requireAuth(request, env, deps);
  if (!authResult.ok) {
    return authResult.response;
  }
  const { auth } = authResult;
  const tenant = await auth.store.getTenant(auth.session.tenant_id);
  if (!tenant) {
    return redirectClearingSession(request, env);
  }
  const [connections, targets, approvers, csrfToken] = await Promise.all([
    auth.store.listConnections(tenant.tenant_id),
    auth.store.listTargets(tenant.tenant_id),
    auth.store.listApprovers(tenant.tenant_id),
    deriveCsrfToken(auth.sessionToken, auth.secret),
  ]);
  const url = new URL(request.url);
  return htmlResponse(
    renderAppPage({
      tenant,
      connections,
      targets,
      approvers,
      csrfToken,
      notice: url.searchParams.get("notice"),
      error: url.searchParams.get("error"),
      githubAppConfigured: Boolean(env.GITHUB_APP_SLUG),
      slackConfigured: Boolean(env.SLACK_CLIENT_ID),
      telegramConfigured: Boolean(env.TELEGRAM_BOT_USERNAME),
    }),
  );
}

type RouteHandler = (
  request: Request,
  env: Env,
  deps: OnboardingDeps,
) => Promise<Response> | Response;

const ROUTES: Readonly<Record<string, RouteHandler>> = {
  "GET /": () => redirect("/login"),
  "GET /login": (_req, env) =>
    htmlResponse(
      renderLoginPage({
        githubOAuthConfigured: Boolean(env.GITHUB_OAUTH_CLIENT_ID),
      }),
    ),
  "GET /app": handleAppDashboard,
  "GET /auth/github/start": handleGithubStart,
  "GET /auth/github/callback": handleGithubCallback,
  "POST /auth/logout": handleLogout,
  "GET /onboarding/github-app/start": handleGithubAppStart,
  "GET /onboarding/github-app/callback": handleGithubAppCallback,
  "GET /onboarding/slack/start": handleSlackStart,
  "GET /onboarding/slack/callback": handleSlackCallback,
  "POST /onboarding/telegram/start": handleTelegramStart,
  "POST /onboarding/cloudflare/token": handleCloudflareToken,
  "POST /app/targets": handleAddTarget,
  "POST /app/targets/delete": handleDeleteTarget,
  "POST /app/approvers": handleAddApprover,
  "POST /app/approvers/delete": handleDeleteApprover,
  "POST /app/connections/delete": handleDeleteConnection,
  "POST /app/settings/budget": handleUpdateBudget,
};

/**
 * Handles Lite Web UI and OAuth / deep-link onboarding routes (ADR 0005).
 * Returns null if the pathname does not match an onboarding or UI route.
 */
export async function handleOnboardingRequest(
  request: Request,
  env: Env,
  deps: OnboardingDeps = {},
): Promise<Response | null> {
  const { pathname } = new URL(request.url);
  const key = `${request.method.toUpperCase()} ${pathname}`;
  const handler = ROUTES[key];
  return handler ? handler(request, env, deps) : null;
}
