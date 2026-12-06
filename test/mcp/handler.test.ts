import { describe, expect, it } from "vitest";
import {
  CloudflareAccessJwksVerifier,
  type AccessTokenVerifier,
} from "../../src/mcp/access-guard.js";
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
      "get_rate_card",
      "check_protected_paths",
      "get_ai_budget_status",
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

function toBase64Url(bytes: Uint8Array): string {
  return Buffer.from(bytes)
    .toString("base64")
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "");
}

describe("CloudflareAccessJwksVerifier (RS256)", () => {
  it("verifies a valid RS256 JWT and rejects wrong audience or tampered signature", async () => {
    const pair = await crypto.subtle.generateKey(
      {
        name: "RSASSA-PKCS1-v1_5",
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256",
      },
      true,
      ["sign", "verify"],
    );
    if (!("publicKey" in pair)) {
      throw new Error("Expected CryptoKeyPair");
    }
    const publicJwk = {
      ...(await crypto.subtle.exportKey("jwk", pair.publicKey)),
      kid: "key-1",
    };

    const header = toBase64Url(
      new TextEncoder().encode(JSON.stringify({ alg: "RS256", kid: "key-1" })),
    );
    const payload = toBase64Url(
      new TextEncoder().encode(
        JSON.stringify({
          iss: "https://team.cloudflareaccess.com",
          aud: ["aud-1"],
          sub: "sub-1",
          email: "brandon@example.com",
          exp: Math.floor(Date.now() / 1000) + 600,
        }),
      ),
    );
    const sig = new Uint8Array(
      await crypto.subtle.sign(
        "RSASSA-PKCS1-v1_5",
        pair.privateKey,
        new TextEncoder().encode(`${header}.${payload}`),
      ),
    );
    const jwt = `${header}.${payload}.${toBase64Url(sig)}`;

    const fakeFetch: typeof fetch = async () =>
      Response.json({ keys: [publicJwk] });
    const verifier = new CloudflareAccessJwksVerifier(fakeFetch);

    const ok = await verifier.verify(jwt, "team.cloudflareaccess.com", "aud-1");
    expect(ok).toEqual({ email: "brandon@example.com", subject: "sub-1" });

    const wrongAud = await verifier.verify(
      jwt,
      "team.cloudflareaccess.com",
      "wrong-aud",
    );
    expect(wrongAud).toBeNull();

    const tampered = await verifier.verify(
      `${header}.${payload}.AAAA`,
      "team.cloudflareaccess.com",
      "aud-1",
    );
    expect(tampered).toBeNull();
  });
});
