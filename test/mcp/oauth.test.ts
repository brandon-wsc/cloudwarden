import { describe, expect, it } from "vitest";
import { handleMcpRequest } from "../../src/mcp/handler.js";
import {
  computePkceS256Challenge,
  handleMcpOAuthRequest,
  MemoryMcpOAuthCodeStore,
  verifyMcpAccessToken,
} from "../../src/mcp/oauth.js";
import {
  createSessionToken,
  deriveCsrfToken,
  SESSION_COOKIE_NAME,
} from "../../src/security/session.js";
import { createDefaultToolRegistry } from "../../src/tools/registry.js";

const SIGNING_SECRET = "s".repeat(48);
const BASE_URL = "https://cloudwarden.example";

async function makeSessionCookie(tenantId: string, githubUserId: string) {
  const token = await createSessionToken(
    {
      tenant_id: tenantId,
      github_user_id: githubUserId,
      github_login: "brandon",
      sv: 1,
      exp: 9_999_999_999,
    },
    SIGNING_SECRET,
  );
  const csrf = await deriveCsrfToken(token, SIGNING_SECRET);
  return { cookie: `${SESSION_COOKIE_NAME}=${token}`, csrf };
}

describe("MCP OAuth 2.1 PKCE & Discovery (ADR 0005)", () => {
  it("serves RFC 9728 protected-resource and RFC 8414 authorization-server metadata", async () => {
    const config = {
      baseUrl: BASE_URL,
      signingSecret: SIGNING_SECRET,
      codeStore: new MemoryMcpOAuthCodeStore(),
    };

    const resourceRes = await handleMcpOAuthRequest(
      new Request(`${BASE_URL}/.well-known/oauth-protected-resource`),
      config,
    );
    expect(resourceRes?.status).toBe(200);
    expect(await resourceRes?.json()).toEqual({
      resource: `${BASE_URL}/mcp`,
      authorization_servers: [BASE_URL],
      bearer_methods_supported: ["header"],
      scopes_supported: ["mcp:read"],
    });

    const serverRes = await handleMcpOAuthRequest(
      new Request(`${BASE_URL}/.well-known/oauth-authorization-server`),
      config,
    );
    expect(serverRes?.status).toBe(200);
    expect(await serverRes?.json()).toMatchObject({
      issuer: BASE_URL,
      authorization_endpoint: `${BASE_URL}/oauth/authorize`,
      token_endpoint: `${BASE_URL}/oauth/token`,
      code_challenge_methods_supported: ["S256"],
    });
  });

  it("rejects non-loopback http redirect_uri and redirects unauthenticated users to /login", async () => {
    const config = {
      baseUrl: BASE_URL,
      signingSecret: SIGNING_SECRET,
      codeStore: new MemoryMcpOAuthCodeStore(),
    };
    const challenge = await computePkceS256Challenge("v".repeat(48));

    const badRedirect = await handleMcpOAuthRequest(
      new Request(
        `${BASE_URL}/oauth/authorize?response_type=code&client_id=ide&redirect_uri=http://evil.example/cb&code_challenge=${challenge}&code_challenge_method=S256`,
      ),
      config,
    );
    expect(badRedirect?.status).toBe(400);

    const fragmentRedirect = await handleMcpOAuthRequest(
      new Request(
        `${BASE_URL}/oauth/authorize?response_type=code&client_id=ide&redirect_uri=${encodeURIComponent("https://ide.example/cb#frag")}&code_challenge=${challenge}&code_challenge_method=S256`,
      ),
      config,
    );
    expect(fragmentRedirect?.status).toBe(400);

    const unauth = await handleMcpOAuthRequest(
      new Request(
        `${BASE_URL}/oauth/authorize?response_type=code&client_id=ide&redirect_uri=http://127.0.0.1:4321/cb&code_challenge=${challenge}&code_challenge_method=S256&state=xyz`,
      ),
      config,
    );
    expect(unauth?.status).toBe(302);
    expect(unauth?.headers.get("location")).toContain("/login?next=");
  });

  it("completes PKCE S256 authorize -> token -> tenant-scoped /mcp tool calls and blocks code replay", async () => {
    const codeStore = new MemoryMcpOAuthCodeStore();
    const nowSeconds = () => 1_750_000_000;
    const config = {
      baseUrl: BASE_URL,
      signingSecret: SIGNING_SECRET,
      codeStore,
      nowSeconds,
    };

    const verifier = "k".repeat(50);
    const challenge = await computePkceS256Challenge(verifier);
    const redirectUri = "http://127.0.0.1:54321/callback";
    const { cookie, csrf } = await makeSessionCookie("ten_alpha", "gh_42");

    // 1. GET consent page
    const consentRes = await handleMcpOAuthRequest(
      new Request(
        `${BASE_URL}/oauth/authorize?response_type=code&client_id=antigravity&redirect_uri=${encodeURIComponent(redirectUri)}&code_challenge=${challenge}&code_challenge_method=S256&state=st1`,
        { headers: { cookie } },
      ),
      config,
    );
    expect(consentRes?.status).toBe(200);
    expect(consentRes?.headers.get("x-frame-options")).toBe("DENY");
    expect(consentRes?.headers.get("content-security-policy")).toContain(
      "frame-ancestors 'none'",
    );
    expect(await consentRes?.text()).toContain("ten_alpha");

    // 2. Reject POST without valid CSRF
    const badCsrf = await handleMcpOAuthRequest(
      new Request(`${BASE_URL}/oauth/authorize`, {
        method: "POST",
        headers: { cookie, "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          csrf_token: "wrong",
          response_type: "code",
          client_id: "antigravity",
          redirect_uri: redirectUri,
          code_challenge: challenge,
          code_challenge_method: "S256",
          decision: "approve",
        }),
      }),
      config,
    );
    expect(badCsrf?.status).toBe(403);

    // 3. Approve consent -> 302 with code
    const approveRes = await handleMcpOAuthRequest(
      new Request(`${BASE_URL}/oauth/authorize`, {
        method: "POST",
        headers: { cookie, "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          csrf_token: csrf,
          response_type: "code",
          client_id: "antigravity",
          redirect_uri: redirectUri,
          code_challenge: challenge,
          code_challenge_method: "S256",
          state: "st1",
          decision: "approve",
        }),
      }),
      config,
    );
    expect(approveRes?.status).toBe(302);
    const redirected = new URL(approveRes!.headers.get("location")!);
    const code = redirected.searchParams.get("code")!;
    expect(code).toBeTruthy();
    expect(redirected.searchParams.get("state")).toBe("st1");

    // 4. Token exchange with valid PKCE verifier
    const tokenRes = await handleMcpOAuthRequest(
      new Request(`${BASE_URL}/oauth/token`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code,
          code_verifier: verifier,
          client_id: "antigravity",
          redirect_uri: redirectUri,
        }),
      }),
      config,
    );
    expect(tokenRes?.status).toBe(200);
    const tokenBody = (await tokenRes!.json()) as {
      access_token: string;
      token_type: string;
    };
    expect(tokenBody.token_type).toBe("Bearer");

    const verified = await verifyMcpAccessToken(
      tokenBody.access_token,
      SIGNING_SECRET,
      nowSeconds(),
    );
    expect(verified?.tenant_id).toBe("ten_alpha");

    // 5. Replaying the same authorization code fails
    const replayRes = await handleMcpOAuthRequest(
      new Request(`${BASE_URL}/oauth/token`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code,
          code_verifier: verifier,
          client_id: "antigravity",
          redirect_uri: redirectUri,
        }),
      }),
      config,
    );
    expect(replayRes?.status).toBe(400);

    // 6. Call /mcp with Bearer token -> tenant-scoped tools work; missing token returns 401 + WWW-Authenticate
    const registry = createDefaultToolRegistry();
    const oauthGuard = {
      signingSecret: SIGNING_SECRET,
      resourceMetadataUrl: `${BASE_URL}/.well-known/oauth-protected-resource`,
      nowSeconds,
    };

    const missingBearer = await handleMcpRequest(
      new Request(`${BASE_URL}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      }),
      {},
      registry,
      () => ({ targets: [] }),
      oauthGuard,
    );
    expect(missingBearer.status).toBe(401);
    expect(missingBearer.headers.get("www-authenticate")).toContain(
      "/.well-known/oauth-protected-resource",
    );

    const protectedCheck = await handleMcpRequest(
      new Request(`${BASE_URL}/mcp`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${tokenBody.access_token}`,
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: {
            name: "check_protected_paths",
            arguments: {
              changed_paths: ["wrangler.jsonc"],
              protected_paths: ["wrangler.jsonc"],
            },
          },
        }),
      }),
      {},
      registry,
      (auth) => ({
        tenantId: auth.tenantId ?? undefined,
        targets: [],
        aiBudget: {
          date_utc: "2026-12-06",
          spent_usd: 0.4,
          cap_usd: 2.0,
          tripped: false,
        },
      }),
      oauthGuard,
    );
    expect(protectedCheck.status).toBe(200);
    const checkJson = (await protectedCheck.json()) as {
      result: { content: { text: string }[] };
    };
    expect(JSON.parse(checkJson.result.content[0]!.text)).toEqual({
      action_kind: "issue",
      matched_protected_paths: ["wrangler.jsonc"],
    });

    const budgetCheck = await handleMcpRequest(
      new Request(`${BASE_URL}/mcp`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${tokenBody.access_token}`,
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: { name: "get_ai_budget_status", arguments: {} },
        }),
      }),
      {},
      registry,
      (auth) => ({
        tenantId: auth.tenantId ?? undefined,
        targets: [],
        // Include extra global fields to verify get_ai_budget_status strips cross-tenant totals
        aiBudget: {
          date_utc: "2026-12-06",
          spent_usd: 0.4,
          cap_usd: 2.0,
          tripped: false,
          global_spent_usd: 99.9,
          global_cap_usd: 100.0,
        } as unknown as {
          date_utc: string;
          spent_usd: number;
          cap_usd: number;
          tripped: boolean;
        },
      }),
      oauthGuard,
    );
    expect(budgetCheck.status).toBe(200);
    const budgetJson = (await budgetCheck.json()) as {
      result: { content: { text: string }[] };
    };
    const parsedBudget = JSON.parse(budgetJson.result.content[0]!.text);
    expect(parsedBudget).toEqual({
      configured: true,
      budget: {
        date_utc: "2026-12-06",
        spent_usd: 0.4,
        cap_usd: 2.0,
        tripped: false,
      },
    });
    expect(JSON.stringify(parsedBudget)).not.toContain("global_spent_usd");
  });
});
