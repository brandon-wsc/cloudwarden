import { z } from "zod";
import {
  decodeBase64Url,
  encodeBase64Url,
  generateRandomToken,
} from "../security/crypto.js";
import {
  deriveCsrfToken,
  readSessionCookie,
  verifyCsrfToken,
  verifySessionToken,
} from "../security/session.js";

export const MCP_ACCESS_TOKEN_TTL_SECONDS = 3600;
const MCP_AUTH_CODE_TTL_SECONDS = 120;
const MIN_SECRET_LENGTH = 32;
const TOKEN_PREFIX = "cw_mcp_v1";

export interface McpOAuthCodeRecord {
  readonly code_hash: string;
  readonly tenant_id: string;
  readonly subject: string;
  readonly client_id: string;
  readonly redirect_uri: string;
  readonly code_challenge: string;
  readonly expires_at: number;
}

export interface McpOAuthCodeStore {
  saveCode(record: McpOAuthCodeRecord): Promise<void>;
  consumeCode(
    codeHash: string,
    nowSeconds: number,
  ): Promise<McpOAuthCodeRecord | null>;
  purgeExpiredCodes?(nowSeconds?: number): Promise<number>;
}

export class D1McpOAuthCodeStore implements McpOAuthCodeStore {
  readonly #db: D1Database;

  constructor(db: D1Database) {
    this.#db = db;
  }

  async saveCode(record: McpOAuthCodeRecord): Promise<void> {
    await this.#db
      .prepare(
        `INSERT INTO mcp_oauth_codes (
           code_hash, tenant_id, subject, client_id, redirect_uri,
           code_challenge, expires_at, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        record.code_hash,
        record.tenant_id,
        record.subject,
        record.client_id,
        record.redirect_uri,
        record.code_challenge,
        record.expires_at,
        new Date().toISOString(),
      )
      .run();
  }

  async consumeCode(
    codeHash: string,
    nowSeconds: number,
  ): Promise<McpOAuthCodeRecord | null> {
    const row = await this.#db
      .prepare(
        `DELETE FROM mcp_oauth_codes
         WHERE code_hash = ? AND expires_at > ?
         RETURNING code_hash, tenant_id, subject, client_id, redirect_uri,
                   code_challenge, expires_at`,
      )
      .bind(codeHash, nowSeconds)
      .first<McpOAuthCodeRecord>();
    return row ?? null;
  }

  async purgeExpiredCodes(
    nowSeconds = Math.floor(Date.now() / 1000),
  ): Promise<number> {
    const result = await this.#db
      .prepare("DELETE FROM mcp_oauth_codes WHERE expires_at <= ?")
      .bind(nowSeconds)
      .run();
    return result.meta.changes ?? 0;
  }
}

export class MemoryMcpOAuthCodeStore implements McpOAuthCodeStore {
  readonly #codes = new Map<string, McpOAuthCodeRecord>();

  async saveCode(record: McpOAuthCodeRecord): Promise<void> {
    this.#codes.set(record.code_hash, record);
  }

  async consumeCode(
    codeHash: string,
    nowSeconds: number,
  ): Promise<McpOAuthCodeRecord | null> {
    const record = this.#codes.get(codeHash);
    this.#codes.delete(codeHash);
    if (!record || record.expires_at <= nowSeconds) {
      return null;
    }
    return record;
  }

  async purgeExpiredCodes(
    nowSeconds = Math.floor(Date.now() / 1000),
  ): Promise<number> {
    let purged = 0;
    for (const [hash, rec] of this.#codes.entries()) {
      if (rec.expires_at <= nowSeconds) {
        this.#codes.delete(hash);
        purged += 1;
      }
    }
    return purged;
  }
}

const mcpAccessPayloadSchema = z.strictObject({
  typ: z.literal("mcp_access"),
  tenant_id: z.string().min(1),
  sub: z.string().min(1),
  scope: z.string().min(1),
  exp: z.number().int().positive(),
});

export type McpAccessTokenPayload = z.infer<typeof mcpAccessPayloadSchema>;

async function sha256Bytes(input: string): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(input),
  );
  return new Uint8Array(digest);
}

export async function sha256Hex(input: string): Promise<string> {
  const bytes = await sha256Bytes(input);
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export async function computePkceS256Challenge(
  codeVerifier: string,
): Promise<string> {
  return encodeBase64Url(await sha256Bytes(codeVerifier));
}

function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function importHmacKey(secret: string): Promise<CryptoKey> {
  if (secret.length < MIN_SECRET_LENGTH) {
    throw new Error(
      `SESSION_SIGNING_SECRET must be at least ${MIN_SECRET_LENGTH} characters`,
    );
  }
  return crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"],
  );
}

export async function issueMcpAccessToken(
  payload: Omit<McpAccessTokenPayload, "typ">,
  secret: string,
): Promise<string> {
  const full: McpAccessTokenPayload = mcpAccessPayloadSchema.parse({
    typ: "mcp_access",
    ...payload,
  });
  const payloadB64 = encodeBase64Url(
    new TextEncoder().encode(JSON.stringify(full)),
  );
  const key = await importHmacKey(secret);
  const sig = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(`${TOKEN_PREFIX}.${payloadB64}`),
  );
  return `${TOKEN_PREFIX}.${payloadB64}.${encodeBase64Url(new Uint8Array(sig))}`;
}

function splitMcpToken(token: string): readonly [string, string] | null {
  const parts = token.split(".");
  if (parts.length !== 3 || parts[0] !== TOKEN_PREFIX) {
    return null;
  }
  return [parts[1]!, parts[2]!];
}

function decodeValidMcpPayload(
  payloadB64: string,
  nowSeconds: number,
): McpAccessTokenPayload | null {
  const raw = new TextDecoder().decode(decodeBase64Url(payloadB64));
  const parsed = mcpAccessPayloadSchema.safeParse(JSON.parse(raw));
  return parsed.success && parsed.data.exp > nowSeconds ? parsed.data : null;
}

function hasUsableSecret(secret: string | undefined): secret is string {
  return typeof secret === "string" && secret.length >= MIN_SECRET_LENGTH;
}

export async function verifyMcpAccessToken(
  token: string,
  secret: string | undefined,
  nowSeconds = Math.floor(Date.now() / 1000),
): Promise<McpAccessTokenPayload | null> {
  if (!hasUsableSecret(secret)) {
    return null;
  }
  const split = splitMcpToken(token);
  if (!split) {
    return null;
  }
  const [payloadB64, sigB64] = split;
  try {
    const key = await importHmacKey(secret);
    const validSig = await crypto.subtle.verify(
      "HMAC",
      key,
      decodeBase64Url(sigB64),
      new TextEncoder().encode(`${TOKEN_PREFIX}.${payloadB64}`),
    );
    return validSig ? decodeValidMcpPayload(payloadB64, nowSeconds) : null;
  } catch {
    return null;
  }
}

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

function hasForbiddenUrlParts(url: URL): boolean {
  return url.hash !== "" || url.username !== "" || url.password !== "";
}

export function isAllowedOAuthRedirectUri(raw: string): boolean {
  try {
    const url = new URL(raw);
    if (hasForbiddenUrlParts(url)) {
      return false;
    }
    if (url.protocol === "https:") {
      return true;
    }
    return url.protocol === "http:" && LOOPBACK_HOSTS.has(url.hostname);
  } catch {
    return false;
  }
}

function escapeHtml(input: string): string {
  return input
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function normalizeBaseUrl(raw: string): string {
  return raw.replace(/\/+$/, "");
}

export interface McpOAuthRouteConfig {
  readonly baseUrl: string;
  readonly signingSecret?: string;
  readonly codeStore: McpOAuthCodeStore | null;
  readonly isSessionVersionValid?: (
    tenantId: string,
    sessionVersion: number,
  ) => Promise<boolean>;
  readonly nowSeconds?: () => number;
}

const authorizeParamsSchema = z.object({
  response_type: z.literal("code"),
  client_id: z.string().min(1).max(200),
  redirect_uri: z.string().min(1).refine(isAllowedOAuthRedirectUri, {
    message: "redirect_uri must be https or loopback http",
  }),
  code_challenge: z.string().min(43).max(128),
  code_challenge_method: z.literal("S256"),
  state: z.string().max(512).optional(),
});

const tokenParamsSchema = z.object({
  grant_type: z.literal("authorization_code"),
  code: z.string().min(1),
  code_verifier: z.string().min(43).max(128),
  client_id: z.string().min(1),
  redirect_uri: z.string().min(1),
});

function renderConsentHtml(params: {
  readonly tenantId: string;
  readonly githubLogin: string;
  readonly clientId: string;
  readonly redirectUri: string;
  readonly codeChallenge: string;
  readonly state: string;
  readonly csrfToken: string;
}): string {
  const redirectOrigin = new URL(params.redirectUri).origin;
  return `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Authorize MCP Client - CloudWarden</title></head>
<body style="font-family:system-ui,sans-serif;max-width:520px;margin:48px auto;padding:0 16px;">
  <h1>Authorize MCP Access</h1>
  <p>Signed in as <strong>${escapeHtml(params.githubLogin)}</strong> (tenant <code>${escapeHtml(params.tenantId)}</code>).</p>
  <p>Client <code>${escapeHtml(params.clientId)}</code> requests read-only <code>/mcp</code> access and will redirect to <code>${escapeHtml(redirectOrigin)}</code>.</p>
  <form method="POST" action="/oauth/authorize">
    <input type="hidden" name="csrf_token" value="${escapeHtml(params.csrfToken)}" />
    <input type="hidden" name="response_type" value="code" />
    <input type="hidden" name="client_id" value="${escapeHtml(params.clientId)}" />
    <input type="hidden" name="redirect_uri" value="${escapeHtml(params.redirectUri)}" />
    <input type="hidden" name="code_challenge" value="${escapeHtml(params.codeChallenge)}" />
    <input type="hidden" name="code_challenge_method" value="S256" />
    <input type="hidden" name="state" value="${escapeHtml(params.state)}" />
    <button type="submit" name="decision" value="approve">Approve</button>
    <button type="submit" name="decision" value="deny">Deny</button>
  </form>
</body>
</html>`;
}

function buildRedirectUrl(
  redirectUri: string,
  params: Record<string, string>,
): string {
  const url = new URL(redirectUri);
  for (const [key, value] of Object.entries(params)) {
    if (value) {
      url.searchParams.set(key, value);
    }
  }
  return url.toString();
}

async function parseTokenBody(
  request: Request,
): Promise<Record<string, string> | null> {
  const contentType = request.headers.get("content-type") ?? "";
  try {
    if (contentType.includes("application/json")) {
      const json = (await request.json()) as Record<string, unknown>;
      const out: Record<string, string> = {};
      for (const [k, v] of Object.entries(json)) {
        if (typeof v === "string") {
          out[k] = v;
        }
      }
      return out;
    }
    const form = new URLSearchParams(await request.text());
    return Object.fromEntries(form.entries());
  } catch {
    return null;
  }
}

async function readAuthenticatedSession(
  request: Request,
  signingSecret: string,
  nowSeconds: number,
  isSessionVersionValid?: McpOAuthRouteConfig["isSessionVersionValid"],
): Promise<{
  readonly sessionCookie: string;
  readonly session: NonNullable<Awaited<ReturnType<typeof verifySessionToken>>>;
} | null> {
  const sessionCookie = readSessionCookie(request);
  if (!sessionCookie) {
    return null;
  }
  const session = await verifySessionToken(
    sessionCookie,
    signingSecret,
    nowSeconds,
  );
  if (!session) {
    return null;
  }
  if (
    isSessionVersionValid &&
    !(await isSessionVersionValid(session.tenant_id, session.sv))
  ) {
    return null;
  }
  return { sessionCookie, session };
}

function requireOAuthConfig(
  config: McpOAuthRouteConfig,
): { readonly signingSecret: string; readonly codeStore: McpOAuthCodeStore } | null {
  if (!hasUsableSecret(config.signingSecret) || !config.codeStore) {
    return null;
  }
  return { signingSecret: config.signingSecret, codeStore: config.codeStore };
}

async function handleAuthorizeGet(
  request: Request,
  config: McpOAuthRouteConfig,
): Promise<Response> {
  const ready = requireOAuthConfig(config);
  if (!ready) {
    return Response.json({ error: "oauth_not_configured" }, { status: 503 });
  }
  const url = new URL(request.url);
  const parsed = authorizeParamsSchema.safeParse(
    Object.fromEntries(url.searchParams.entries()),
  );
  if (!parsed.success) {
    return Response.json(
      { error: "invalid_request", issues: parsed.error.issues },
      { status: 400 },
    );
  }

  const auth = await readAuthenticatedSession(
    request,
    ready.signingSecret,
    getNowSeconds(config),
    config.isSessionVersionValid,
  );
  if (!auth) {
    const next = encodeURIComponent(`${url.pathname}${url.search}`);
    return Response.redirect(
      `${normalizeBaseUrl(config.baseUrl)}/login?next=${next}`,
      302,
    );
  }

  const csrfToken = await deriveCsrfToken(auth.sessionCookie, ready.signingSecret);
  const html = renderConsentHtml({
    tenantId: auth.session.tenant_id,
    githubLogin: auth.session.github_login,
    clientId: parsed.data.client_id,
    redirectUri: parsed.data.redirect_uri,
    codeChallenge: parsed.data.code_challenge,
    state: parsed.data.state ?? "",
    csrfToken,
  });
  return new Response(html, {
    status: 200,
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

async function issueAuthCodeRedirect(
  params: z.infer<typeof authorizeParamsSchema>,
  session: { readonly tenant_id: string; readonly github_user_id: string },
  codeStore: McpOAuthCodeStore,
  nowSeconds: number,
): Promise<Response> {
  const code = generateRandomToken(24);
  await codeStore.saveCode({
    code_hash: await sha256Hex(code),
    tenant_id: session.tenant_id,
    subject: session.github_user_id,
    client_id: params.client_id,
    redirect_uri: params.redirect_uri,
    code_challenge: params.code_challenge,
    expires_at: nowSeconds + MCP_AUTH_CODE_TTL_SECONDS,
  });
  return Response.redirect(
    buildRedirectUrl(params.redirect_uri, { code, state: params.state ?? "" }),
    302,
  );
}

async function validateAuthorizePostForm(
  request: Request,
  sessionCookie: string,
  signingSecret: string,
): Promise<
  | {
      readonly ok: true;
      readonly params: z.infer<typeof authorizeParamsSchema>;
      readonly approved: boolean;
    }
  | { readonly ok: false; readonly response: Response }
> {
  const form = new URLSearchParams(await request.text());
  const csrfValid = await verifyCsrfToken(
    sessionCookie,
    form.get("csrf_token") ?? "",
    signingSecret,
  );
  if (!csrfValid) {
    return {
      ok: false,
      response: Response.json({ error: "invalid_csrf_token" }, { status: 403 }),
    };
  }
  const parsed = authorizeParamsSchema.safeParse(
    Object.fromEntries(form.entries()),
  );
  if (!parsed.success) {
    return {
      ok: false,
      response: Response.json({ error: "invalid_request" }, { status: 400 }),
    };
  }
  return {
    ok: true,
    params: parsed.data,
    approved: form.get("decision") === "approve",
  };
}

function getNowSeconds(config: McpOAuthRouteConfig): number {
  return config.nowSeconds ? config.nowSeconds() : Math.floor(Date.now() / 1000);
}

async function handleAuthorizePost(
  request: Request,
  config: McpOAuthRouteConfig,
): Promise<Response> {
  const ready = requireOAuthConfig(config);
  if (!ready) {
    return Response.json({ error: "oauth_not_configured" }, { status: 503 });
  }
  const auth = await readAuthenticatedSession(
    request,
    ready.signingSecret,
    getNowSeconds(config),
    config.isSessionVersionValid,
  );
  if (!auth) {
    return Response.json({ error: "unauthorized" }, { status: 401 });
  }
  const validated = await validateAuthorizePostForm(
    request,
    auth.sessionCookie,
    ready.signingSecret,
  );
  if (!validated.ok) {
    return validated.response;
  }
  if (!validated.approved) {
    return Response.redirect(
      buildRedirectUrl(validated.params.redirect_uri, {
        error: "access_denied",
        state: validated.params.state ?? "",
      }),
      302,
    );
  }
  return issueAuthCodeRedirect(
    validated.params,
    auth.session,
    ready.codeStore,
    getNowSeconds(config),
  );
}

async function isCodeBindingValid(
  record: McpOAuthCodeRecord,
  params: z.infer<typeof tokenParamsSchema>,
): Promise<boolean> {
  const expectedChallenge = await computePkceS256Challenge(params.code_verifier);
  return (
    record.client_id === params.client_id &&
    record.redirect_uri === params.redirect_uri &&
    timingSafeEqual(expectedChallenge, record.code_challenge)
  );
}

async function handleTokenPost(
  request: Request,
  config: McpOAuthRouteConfig,
): Promise<Response> {
  const ready = requireOAuthConfig(config);
  if (!ready) {
    return Response.json({ error: "oauth_not_configured" }, { status: 503 });
  }
  const rawBody = await parseTokenBody(request);
  const parsed = tokenParamsSchema.safeParse(rawBody);
  if (!parsed.success) {
    return Response.json({ error: "invalid_request" }, { status: 400 });
  }

  const now = (config.nowSeconds ?? (() => Math.floor(Date.now() / 1000)))();
  const record = await ready.codeStore.consumeCode(
    await sha256Hex(parsed.data.code),
    now,
  );
  if (!record || !(await isCodeBindingValid(record, parsed.data))) {
    return Response.json({ error: "invalid_grant" }, { status: 400 });
  }

  const accessToken = await issueMcpAccessToken(
    {
      tenant_id: record.tenant_id,
      sub: record.subject,
      scope: "mcp:read",
      exp: now + MCP_ACCESS_TOKEN_TTL_SECONDS,
    },
    ready.signingSecret,
  );

  return Response.json(
    {
      access_token: accessToken,
      token_type: "Bearer",
      expires_in: MCP_ACCESS_TOKEN_TTL_SECONDS,
      scope: "mcp:read",
    },
    { headers: { "cache-control": "no-store" } },
  );
}

function handleDiscoveryGet(pathname: string, base: string): Response | null {
  if (pathname === "/.well-known/oauth-protected-resource") {
    return Response.json({
      resource: `${base}/mcp`,
      authorization_servers: [base],
      bearer_methods_supported: ["header"],
      scopes_supported: ["mcp:read"],
    });
  }
  if (pathname === "/.well-known/oauth-authorization-server") {
    return Response.json({
      issuer: base,
      authorization_endpoint: `${base}/oauth/authorize`,
      token_endpoint: `${base}/oauth/token`,
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code"],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["none"],
      scopes_supported: ["mcp:read"],
    });
  }
  return null;
}

function dispatchAuthorizeRoute(
  request: Request,
  config: McpOAuthRouteConfig,
): Promise<Response> | Response {
  if (request.method === "GET") {
    return handleAuthorizeGet(request, config);
  }
  if (request.method === "POST") {
    return handleAuthorizePost(request, config);
  }
  return Response.json({ error: "method_not_allowed" }, { status: 405 });
}

/**
 * Handles OAuth 2.1 discovery and PKCE endpoints for stateless /mcp (ADR 0005).
 * Returns null if the request path is not an MCP OAuth route.
 */
export async function handleMcpOAuthRequest(
  request: Request,
  config: McpOAuthRouteConfig,
): Promise<Response | null> {
  const { pathname } = new URL(request.url);
  if (request.method === "GET") {
    const discovery = handleDiscoveryGet(pathname, normalizeBaseUrl(config.baseUrl));
    if (discovery) {
      return discovery;
    }
  }
  if (pathname === "/oauth/authorize") {
    return dispatchAuthorizeRoute(request, config);
  }
  if (pathname === "/oauth/token") {
    return request.method === "POST"
      ? handleTokenPost(request, config)
      : Response.json({ error: "method_not_allowed" }, { status: 405 });
  }
  return null;
}
