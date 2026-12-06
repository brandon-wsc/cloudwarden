import type { ToolContext, ToolRegistry } from "../tools/registry.js";
import {
  verifyCloudflareAccess,
  type AccessGuardConfig,
} from "./access-guard.js";
import { verifyMcpAccessToken } from "./oauth.js";

const MCP_PROTOCOL_VERSION = "2025-03-26";

export interface McpOAuthGuardConfig {
  readonly signingSecret?: string;
  readonly resourceMetadataUrl?: string;
  readonly nowSeconds?: () => number;
}

export interface McpAuthContext {
  readonly mode: "oauth" | "cloudflare_access";
  readonly tenantId: string | null;
  readonly subject: string;
}

export type ToolContextResolver =
  | ToolContext
  | ((auth: McpAuthContext) => ToolContext | Promise<ToolContext>);

interface JsonRpcRequest {
  readonly jsonrpc?: string;
  readonly id?: string | number | null;
  readonly method?: string;
  readonly params?: Record<string, unknown>;
}

function jsonRpcResponse(
  id: string | number | null,
  result: unknown,
): Response {
  return new Response(
    JSON.stringify({ jsonrpc: "2.0", id, result }),
    {
      status: 200,
      headers: { "content-type": "application/json; charset=utf-8" },
    },
  );
}

function jsonRpcError(
  id: string | number | null,
  code: number,
  message: string,
  httpStatus = 200,
  extraHeaders?: Record<string, string>,
): Response {
  return new Response(
    JSON.stringify({ jsonrpc: "2.0", id, error: { code, message } }),
    {
      status: httpStatus,
      headers: {
        "content-type": "application/json; charset=utf-8",
        ...extraHeaders,
      },
    },
  );
}

async function handleToolCall(
  id: string | number | null,
  params: Record<string, unknown>,
  registry: ToolRegistry,
  context: ToolContext,
): Promise<Response> {
  const name = typeof params["name"] === "string" ? params["name"] : "";
  if (!name) {
    return jsonRpcError(id, -32602, "Missing tool name");
  }
  try {
    const output = await registry.invoke(
      name,
      params["arguments"] ?? {},
      context,
    );
    return jsonRpcResponse(id, {
      content: [{ type: "text", text: JSON.stringify(output, null, 2) }],
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return jsonRpcError(id, -32602, message);
  }
}

async function dispatchRpcMethod(
  rpc: JsonRpcRequest,
  registry: ToolRegistry,
  context: ToolContext,
): Promise<Response> {
  const id = rpc.id ?? null;
  switch (rpc.method) {
    case "initialize":
      return jsonRpcResponse(id, {
        protocolVersion: MCP_PROTOCOL_VERSION,
        serverInfo: { name: "cloudwarden", version: "0.1.0" },
        capabilities: { tools: {} },
      });
    case "tools/list":
      return jsonRpcResponse(id, { tools: registry.listDescriptors() });
    case "tools/call":
      return handleToolCall(id, rpc.params ?? {}, registry, context);
    default:
      return jsonRpcError(id, -32601, `Method not found: ${String(rpc.method)}`);
  }
}

async function parseJsonRpcBody(
  request: Request,
): Promise<
  | { readonly ok: true; readonly rpc: JsonRpcRequest }
  | { readonly ok: false; readonly response: Response }
> {
  try {
    const rpc = (await request.json()) as JsonRpcRequest;
    if (rpc.jsonrpc !== "2.0" || typeof rpc.method !== "string") {
      return {
        ok: false,
        response: jsonRpcError(
          rpc.id ?? null,
          -32600,
          "Invalid JSON-RPC 2.0 request",
          400,
        ),
      };
    }
    return { ok: true, rpc };
  } catch {
    return {
      ok: false,
      response: jsonRpcError(null, -32700, "Invalid JSON payload", 400),
    };
  }
}

function extractBearerToken(request: Request): string | null {
  const header = request.headers.get("authorization");
  if (!header) {
    return null;
  }
  const match = /^Bearer\s+(\S+)$/i.exec(header.trim());
  return match?.[1] ?? null;
}

function buildWwwAuthenticateHeader(
  oauthConfig: McpOAuthGuardConfig | undefined,
): Record<string, string> | undefined {
  if (!oauthConfig?.resourceMetadataUrl) {
    return undefined;
  }
  return {
    "www-authenticate": `Bearer resource_metadata="${oauthConfig.resourceMetadataUrl}"`,
  };
}

type AuthOutcome =
  | { readonly ok: true; readonly auth: McpAuthContext }
  | { readonly ok: false; readonly status: 401 | 503; readonly error: string };

async function tryAuthenticateOAuth(
  bearer: string,
  oauthConfig: McpOAuthGuardConfig,
): Promise<AuthOutcome> {
  const verified = await verifyMcpAccessToken(
    bearer,
    oauthConfig.signingSecret,
    oauthConfig.nowSeconds ? oauthConfig.nowSeconds() : undefined,
  );
  if (!verified || !verified.scope.split(" ").includes("mcp:read")) {
    return { ok: false, status: 401, error: "invalid_oauth_token" };
  }
  return {
    ok: true,
    auth: {
      mode: "oauth",
      tenantId: verified.tenant_id,
      subject: verified.sub,
    },
  };
}

async function tryAuthenticateAccess(
  request: Request,
  accessConfig: AccessGuardConfig,
): Promise<AuthOutcome> {
  const access = await verifyCloudflareAccess(request, accessConfig);
  if (!access.ok) {
    return access;
  }
  return {
    ok: true,
    auth: {
      mode: "cloudflare_access",
      tenantId: null,
      subject: access.identity.subject,
    },
  };
}

function hasAccessConfig(config: AccessGuardConfig): boolean {
  return Boolean(config.teamDomain && config.audience);
}

function hasUsableOAuthSecret(
  config: McpOAuthGuardConfig | undefined,
): boolean {
  return Boolean(config?.signingSecret && config.signingSecret.length >= 32);
}

async function authenticateMcpRequest(
  request: Request,
  accessConfig: AccessGuardConfig,
  oauthConfig?: McpOAuthGuardConfig,
): Promise<AuthOutcome> {
  const bearer = extractBearerToken(request);
  const hasOAuth = hasUsableOAuthSecret(oauthConfig);
  if (bearer && hasOAuth) {
    return tryAuthenticateOAuth(bearer, oauthConfig!);
  }
  if (hasAccessConfig(accessConfig)) {
    return tryAuthenticateAccess(request, accessConfig);
  }
  return hasOAuth
    ? { ok: false, status: 401, error: "missing_oauth_token" }
    : { ok: false, status: 503, error: "mcp_auth_not_configured" };
}

/**
 * Stateless Streamable HTTP /mcp surface behind fail-closed OAuth 2.1 or
 * Cloudflare Access (ADR 0002 & ADR 0005).
 */
export async function handleMcpRequest(
  request: Request,
  accessConfig: AccessGuardConfig,
  registry: ToolRegistry,
  context: ToolContextResolver,
  oauthConfig?: McpOAuthGuardConfig,
): Promise<Response> {
  const auth = await authenticateMcpRequest(request, accessConfig, oauthConfig);
  if (!auth.ok) {
    const headers =
      auth.status === 401 ? buildWwwAuthenticateHeader(oauthConfig) : undefined;
    return jsonRpcError(null, -32001, auth.error, auth.status, headers);
  }
  if (request.method !== "POST") {
    return jsonRpcError(null, -32600, "Only POST is supported on /mcp", 405);
  }
  const parsed = await parseJsonRpcBody(request);
  if (!parsed.ok) {
    return parsed.response;
  }
  const resolvedContext =
    typeof context === "function" ? await context(auth.auth) : context;
  return dispatchRpcMethod(parsed.rpc, registry, resolvedContext);
}
