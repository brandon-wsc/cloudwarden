import { describe, expect, it } from "vitest";
import {
  GitHubAppClient,
  mintGitHubAppJwt,
} from "../../src/adapters/github-app.js";
import type { TargetRegistryEntry } from "../../src/domain/types.js";
import type { GitHubAppPort } from "../../src/ports/github.js";
import { encodeBase64 } from "../../src/security/crypto.js";
import { PullOnlyTargetConfigLoader } from "../../src/telemetry/config-loader.js";

async function generateTestPkcs8Pem(): Promise<string> {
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
  if (!("privateKey" in pair)) {
    throw new Error("Expected CryptoKeyPair");
  }
  const exported = await crypto.subtle.exportKey("pkcs8", pair.privateKey);
  if (!(exported instanceof ArrayBuffer)) {
    throw new Error("Expected ArrayBuffer");
  }
  const der = new Uint8Array(exported);
  return `-----BEGIN PRIVATE KEY-----\n${encodeBase64(der)}\n-----END PRIVATE KEY-----`;
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

describe("GitHubAppClient & PullOnlyTargetConfigLoader", () => {
  it("mints a valid RS256 App JWT and reads base64 files via installation token", async () => {
    const pem = await generateTestPkcs8Pem();
    const jwt = await mintGitHubAppJwt("12345", pem, 1_700_000_000);
    expect(jwt.split(".")).toHaveLength(3);

    const mockFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url.endsWith("/app/installations/9001/access_tokens")) {
        return jsonResponse({
          token: "ghs_install_token",
          expires_at: "2099-01-01T00:00:00Z",
        });
      }
      if (url.includes("/contents/cloudwarden.json")) {
        const content = encodeBase64(
          new TextEncoder().encode(
            JSON.stringify({
              schema_version: 1,
              target_id: "cardex",
              plan: "free",
            }),
          ),
        );
        return jsonResponse({
          path: "cloudwarden.json",
          sha: "sha_abc",
          encoding: "base64",
          content,
        });
      }
      if (url.includes("/contents/missing.json")) {
        return jsonResponse({ message: "Not Found" }, 404);
      }
      return jsonResponse({}, 404);
    };

    const client = new GitHubAppClient({
      appId: "12345",
      privateKeyPem: pem,
      installationId: "9001",
      fetchFn: mockFetch,
    });

    const file = await client.readFile(
      "brandon-wsc/cardex",
      "cloudwarden.json",
      "main",
    );
    expect(file?.sha).toBe("sha_abc");
    expect(JSON.parse(file!.content)).toMatchObject({ target_id: "cardex" });

    const missing = await client.readFile(
      "brandon-wsc/cardex",
      "missing.json",
      "main",
    );
    expect(missing).toBeNull();
  });

  it("rejects cloudwarden.json containing secret keys and falls back to last-known-good", async () => {
    const target: TargetRegistryEntry = {
      target_id: "cardex",
      github_repo: "brandon-wsc/cardex",
      default_branch: "main",
      cloudflare_account_id: "acct_1",
    };

    let now = 1000;
    let fileContent = JSON.stringify({
      schema_version: 1,
      target_id: "cardex",
      plan: "paid",
      telemetry: { workers: ["cardex-api"] },
    });

    const mockGitHub: GitHubAppPort = {
      readFile: async () => ({
        path: "cloudwarden.json",
        content: fileContent,
        sha: "sha1",
      }),
      listRecentCommits: async () => [],
      createIssue: async () => ({ number: 1, url: "https://github.com/o/r/issues/1" }),
      createDraftPr: async () => ({ number: 2, url: "https://github.com/o/r/pull/2" }),
    };

    const loader = new PullOnlyTargetConfigLoader(60_000, () => now);
    const first = await loader.load("ten_1", target, mockGitHub);
    expect(first.source).toBe("fresh");
    expect(first.config.plan).toBe("paid");

    // Advance past TTL and inject a forbidden secret key into cloudwarden.json
    now += 120_000;
    fileContent = JSON.stringify({
      schema_version: 1,
      target_id: "cardex",
      plan: "paid",
      api_token: "leaked",
    });

    const second = await loader.load("ten_1", target, mockGitHub);
    expect(second.source).toBe("fallback_last_good");
    expect(second.warning).toContain("Forbidden secret-like key");
    expect(second.config.telemetry.workers).toEqual(["cardex-api"]);
  });

  it("rejects path traversal segments and creates Draft PRs off slash-named branches", async () => {
    const pem = await generateTestPkcs8Pem();
    const seenUrls: string[] = [];
    let draftFlag: unknown;

    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      seenUrls.push(url);
      if (url.endsWith("/access_tokens")) {
        return jsonResponse({
          token: "ghs_tok",
          expires_at: "2099-01-01T00:00:00Z",
        });
      }
      if (url.endsWith("/git/ref/heads/release/v1.0")) {
        return jsonResponse({ object: { sha: "base_sha_123" } });
      }
      if (url.endsWith("/git/refs")) {
        return jsonResponse({ ref: "refs/heads/fix/cw-1" }, 201);
      }
      if (url.includes("/contents/src/config.ts") && init?.method === "PUT") {
        return jsonResponse({ content: { sha: "new_sha" } }, 200);
      }
      if (url.includes("/contents/src/config.ts")) {
        return jsonResponse({ message: "Not Found" }, 404);
      }
      if (url.endsWith("/pulls")) {
        const body = JSON.parse(String(init?.body)) as { draft?: boolean };
        draftFlag = body.draft;
        return jsonResponse(
          { number: 42, html_url: "https://github.com/brandon-wsc/cardex/pull/42" },
          201,
        );
      }
      return jsonResponse({}, 404);
    };

    const client = new GitHubAppClient({
      appId: "12345",
      privateKeyPem: pem,
      installationId: "9001",
      fetchFn: mockFetch,
    });

    await expect(
      client.readFile("brandon-wsc/cardex", "../pulls", "main"),
    ).rejects.toThrow(/Unsafe file path segment/);
    await expect(
      client.readFile("../evil", "cloudwarden.json", "main"),
    ).rejects.toThrow(/Unsafe repo owner segment/);

    const pr = await client.createDraftPr({
      repo: "brandon-wsc/cardex",
      base_branch: "release/v1.0",
      head_branch: "fix/cw-1",
      title: "fix(d1): add index",
      body: "Approved remediation",
      files: [{ path: "src/config.ts", content: "export const x = 1;\n" }],
    });
    expect(pr.number).toBe(42);
    expect(draftFlag).toBe(true);
    expect(
      seenUrls.some((u) => u.endsWith("/git/ref/heads/release/v1.0")),
    ).toBe(true);
  });
});
