import { describe, expect, it } from "vitest";
import type { AccessTokenVerifier } from "../../src/mcp/access-guard.js";
import { handleMcpRequest } from "../../src/mcp/handler.js";
import { createDefaultToolRegistry } from "../../src/tools/registry.js";

const fakeVerifier: AccessTokenVerifier = {
  async verify(jwt) {
    if (jwt === "valid-jwt") {
      return { email: "brandon@example.com", subject: "user-1" };
    }
    return null;
  },
};

const toolContext = {
  targets: [
    {
      target_id: "cardex",
      github_repo: "brandon-wsc/cardex",
      default_branch: "main",
      cloudflare_account_id: "secret-account-id-do-not-expose",
    },
  ],
};

function mcpPost(body: unknown, jwt?: string): Request {
  const headers = new Headers({ "content-type": "application/json" });
  if (jwt) {
    headers.set("cf-access-jwt-assertion", jwt);
  }
  return new Request("https://cloudwarden.example/mcp", {
    method: "POST",
    headers,
    body: JSON.stringify(body),
  });
}

describe("Stateless /mcp surface (ADR 0002)", () => {
  it("fails closed when Cloudflare Access config or JWT is missing/invalid", async () => {
    const registry = createDefaultToolRegistry();

    const unconfigured = await handleMcpRequest(
      mcpPost({ jsonrpc: "2.0", id: 1, method: "tools/list" }, "valid-jwt"),
      {},
      registry,
      toolContext,
    );
    expect(unconfigured.status).toBe(503);

    const missingJwt = await handleMcpRequest(
      mcpPost({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      {
        teamDomain: "team.cloudflareaccess.com",
        audience: "aud-1",
        verifier: fakeVerifier,
      },
      registry,
      toolContext,
    );
    expect(missingJwt.status).toBe(401);

    const badJwt = await handleMcpRequest(
      mcpPost({ jsonrpc: "2.0", id: 1, method: "tools/list" }, "bad-jwt"),
      {
        teamDomain: "team.cloudflareaccess.com",
        audience: "aud-1",
        verifier: fakeVerifier,
      },
      registry,
      toolContext,
    );
    expect(badJwt.status).toBe(401);
  });

  it("serves tools/list and tools/call without leaking account IDs", async () => {
    const registry = createDefaultToolRegistry();
    const accessConfig = {
      teamDomain: "team.cloudflareaccess.com",
      audience: "aud-1",
      verifier: fakeVerifier,
    };

    const listRes = await handleMcpRequest(
      mcpPost({ jsonrpc: "2.0", id: 1, method: "tools/list" }, "valid-jwt"),
      accessConfig,
      registry,
      toolContext,
    );
    expect(listRes.status).toBe(200);
    const listBody = (await listRes.json()) as {
      result: { tools: { name: string }[] };
    };
    expect(listBody.result.tools.map((t) => t.name)).toEqual([
      "list_targets",
      "estimate_rate_card_cost",
    ]);

    const callRes = await handleMcpRequest(
      mcpPost(
        {
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: { name: "list_targets", arguments: {} },
        },
        "valid-jwt",
      ),
      accessConfig,
      registry,
      toolContext,
    );
    const rawText = await callRes.text();
    expect(callRes.status).toBe(200);
    expect(rawText).toContain("cardex");
    expect(rawText).not.toContain("secret-account-id-do-not-expose");
  });
});
