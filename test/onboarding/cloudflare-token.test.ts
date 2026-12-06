import { describe, expect, it } from "vitest";
import {
  buildCloudflareReadOnlyTokenDeepLink,
  verifyReadOnlyCloudflareToken,
} from "../../src/onboarding/cloudflare-token.js";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

describe("Cloudflare read-only token verifier", () => {
  it("builds a pre-filled deep-link containing only read permission groups", () => {
    const url = new URL(buildCloudflareReadOnlyTokenDeepLink());
    expect(url.origin).toBe("https://dash.cloudflare.com");
    const groups = JSON.parse(
      url.searchParams.get("permissionGroupKeys") ?? "[]",
    ) as { key: string; type: string }[];
    expect(groups.length).toBeGreaterThan(0);
    expect(groups.every((g) => g.type === "read")).toBe(true);
  });

  it("accepts an active strictly read-only token with account access", async () => {
    const mockFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url.endsWith("/user/tokens/verify")) {
        return jsonResponse({
          success: true,
          result: { id: "tok_123", status: "active" },
        });
      }
      if (url.endsWith("/user/tokens/tok_123")) {
        return jsonResponse({
          success: true,
          result: {
            policies: [
              {
                effect: "allow",
                permission_groups: [
                  { id: "1", name: "Account Analytics Read" },
                  { id: "2", name: "Workers Scripts Read" },
                  { id: "3", name: "Billing Read" },
                ],
              },
            ],
          },
        });
      }
      if (url.endsWith("/accounts/acct_1")) {
        return jsonResponse({ success: true, result: { id: "acct_1" } });
      }
      return jsonResponse({ success: false }, 404);
    };

    const result = await verifyReadOnlyCloudflareToken(
      "cf-ro-token",
      "acct_1",
      mockFetch,
    );
    expect(result).toEqual({
      ok: true,
      tokenId: "tok_123",
      permissionNames: [
        "Account Analytics Read",
        "Workers Scripts Read",
        "Billing Read",
      ],
    });
  });

  it("rejects any token with Write or Edit permission groups fail-closed", async () => {
    const mockFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url.endsWith("/user/tokens/verify")) {
        return jsonResponse({
          success: true,
          result: { id: "tok_write", status: "active" },
        });
      }
      return jsonResponse({
        success: true,
        result: {
          policies: [
            {
              effect: "allow",
              permission_groups: [
                { id: "1", name: "Account Analytics Read" },
                { id: "2", name: "Workers Scripts Edit" },
              ],
            },
          ],
        },
      });
    };

    const result = await verifyReadOnlyCloudflareToken(
      "cf-write-token",
      "acct_1",
      mockFetch,
    );
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.code).toBe("write_scope_rejected");
    }
  });

  it("fails closed when token policies cannot be inspected", async () => {
    const mockFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url.endsWith("/user/tokens/verify")) {
        return jsonResponse({
          success: true,
          result: { id: "tok_opaque", status: "active" },
        });
      }
      return jsonResponse({ success: false }, 403);
    };

    const result = await verifyReadOnlyCloudflareToken(
      "cf-opaque-token",
      "acct_1",
      mockFetch,
    );
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.code).toBe("unverifiable_scope");
    }
  });

  it("fails closed on empty permission_groups or non-read permission names like Account Administrator", async () => {
    const mockFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url.endsWith("/user/tokens/verify")) {
        return jsonResponse({
          success: true,
          result: { id: "tok_admin", status: "active" },
        });
      }
      return jsonResponse({
        success: true,
        result: {
          policies: [
            {
              effect: "allow",
              permission_groups: [{ id: "9", name: "Account Administrator" }],
            },
          ],
        },
      });
    };

    const adminRes = await verifyReadOnlyCloudflareToken(
      "cf-admin-token",
      "acct_1",
      mockFetch,
    );
    expect(adminRes.ok).toBe(false);
    if (!adminRes.ok) {
      expect(adminRes.code).toBe("write_scope_rejected");
    }

    const emptyFetch: typeof fetch = async (input) => {
      if (String(input).endsWith("/user/tokens/verify")) {
        return jsonResponse({
          success: true,
          result: { id: "tok_empty", status: "active" },
        });
      }
      return jsonResponse({
        success: true,
        result: { policies: [{ effect: "allow", permission_groups: [] }] },
      });
    };

    const emptyRes = await verifyReadOnlyCloudflareToken(
      "cf-empty-token",
      "acct_1",
      emptyFetch,
    );
    expect(emptyRes.ok).toBe(false);
    if (!emptyRes.ok) {
      expect(emptyRes.code).toBe("write_scope_rejected");
    }
  });

  it("rejects non-allowlisted permission names that contain the word Read", async () => {
    const mockFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url.endsWith("/user/tokens/verify")) {
        return jsonResponse({
          success: true,
          result: { id: "tok_tricky", status: "active" },
        });
      }
      if (url.endsWith("/user/tokens/tok_tricky")) {
        return jsonResponse({
          success: true,
          result: {
            policies: [
              {
                effect: "allow",
                permission_groups: [
                  { id: "99", name: "Workers Read and Publish" },
                ],
              },
            ],
          },
        });
      }
      return jsonResponse({ success: true, result: { id: "acct_1" } });
    };

    const result = await verifyReadOnlyCloudflareToken(
      "cf-tricky-token",
      "acct_1",
      mockFetch,
    );
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.code).toBe("write_scope_rejected");
    }
  });

  it("verifies account-owned read-only tokens via account token endpoints", async () => {
    const mockFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url.endsWith("/user/tokens/verify")) {
        return jsonResponse({ success: false }, 401);
      }
      if (url.endsWith("/accounts/acct_1/tokens/verify")) {
        return jsonResponse({
          success: true,
          result: { id: "atok_456", status: "active" },
        });
      }
      if (url.endsWith("/accounts/acct_1/tokens/atok_456")) {
        return jsonResponse({
          success: true,
          result: {
            policies: [
              {
                effect: "allow",
                permission_groups: [
                  { id: "1", name: "Account Analytics Read" },
                  { id: "2", name: "Account API Tokens Read" },
                ],
              },
            ],
          },
        });
      }
      if (url.endsWith("/accounts/acct_1")) {
        return jsonResponse({ success: true, result: { id: "acct_1" } });
      }
      return jsonResponse({ success: false }, 404);
    };

    const result = await verifyReadOnlyCloudflareToken(
      "cfat_account_ro_token",
      "acct_1",
      mockFetch,
    );
    expect(result).toEqual({
      ok: true,
      tokenId: "atok_456",
      permissionNames: ["Account Analytics Read", "Account API Tokens Read"],
    });
  });
});
