import type { ToolContext, ToolRegistry } from "../tools/registry.js";
import {
  verifyCloudflareAccess,
  type AccessGuardConfig,
} from "./access-guard.js";

const MCP_PROTOCOL_VERSION = "2025-03-26";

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
): Response {
  return new Response(
    JSON.stringify({ jsonrpc: "2.0", id, error: { code, message } }),
    {
      status: httpStatus,
      headers: { "content-type": "application/json; charset=utf-8" },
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

/**
 * Stateless Streamable HTTP /mcp surface behind fail-closed Cloudflare Access (ADR 0002).
 */
export async function handleMcpRequest(
  request: Request,
  accessConfig: AccessGuardConfig,
  registry: ToolRegistry,
  context: ToolContext | (() => ToolContext),
): Promise<Response> {
  const auth = await verifyCloudflareAccess(request, accessConfig);
  if (!auth.ok) {
    return jsonRpcError(null, -32001, auth.error, auth.status);
  }
  if (request.method !== "POST") {
    return jsonRpcError(null, -32600, "Only POST is supported on /mcp", 405);
  }
  const parsed = await parseJsonRpcBody(request);
  if (!parsed.ok) {
    return parsed.response;
  }
  const resolvedContext = typeof context === "function" ? context() : context;
  return dispatchRpcMethod(parsed.rpc, registry, resolvedContext);
}
