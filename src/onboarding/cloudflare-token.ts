import { z } from "zod";

const CF_API_BASE = "https://api.cloudflare.com/client/v4";

const READONLY_PERMISSION_GROUPS = [
  { key: "account_analytics", type: "read" },
  { key: "workers_scripts", type: "read" },
  { key: "d1", type: "read" },
  { key: "workers_kv_storage", type: "read" },
  { key: "workers_r2", type: "read" },
  { key: "billing", type: "read" },
  { key: "api_tokens", type: "read" },
] as const;

export function buildCloudflareReadOnlyTokenDeepLink(): string {
  const params = new URLSearchParams({
    permissionGroupKeys: JSON.stringify(READONLY_PERMISSION_GROUPS),
    name: "CloudWarden Read-Only Telemetry",
  });
  return `https://dash.cloudflare.com/profile/api-tokens?${params.toString()}`;
}

export type CloudflareTokenVerificationResult =
  | {
      readonly ok: true;
      readonly tokenId: string;
      readonly permissionNames: readonly string[];
    }
  | {
      readonly ok: false;
      readonly code:
        | "invalid_token"
        | "inactive_token"
        | "unverifiable_scope"
        | "write_scope_rejected"
        | "account_inaccessible";
      readonly message: string;
    };

const VerifyTokenSchema = z.object({
  success: z.boolean(),
  result: z
    .object({
      id: z.string().min(1),
      status: z.string().min(1),
    })
    .optional(),
});

const TokenDetailSchema = z.object({
  success: z.boolean(),
  result: z
    .object({
      policies: z.array(
        z.object({
          effect: z.string(),
          permission_groups: z.array(
            z.object({
              id: z.string(),
              name: z.string(),
            }),
          ),
        }),
      ),
    })
    .optional(),
});

const READ_SCOPE_PATTERN = /\bread\b/i;
const WRITE_SCOPE_PATTERN =
  /\b(write|edit|admin|administrator|delete|purge|create|update|manage|deploy)\b/i;

function cfHeaders(token: string): HeadersInit {
  return {
    authorization: `Bearer ${token}`,
    accept: "application/json",
  };
}

async function safeReadJson(res: Response): Promise<unknown> {
  try {
    return await res.json();
  } catch {
    return null;
  }
}

function isReadOnlyGroupName(name: string): boolean {
  return READ_SCOPE_PATTERN.test(name) && !WRITE_SCOPE_PATTERN.test(name);
}

function inspectPolicies(
  policies: readonly {
    readonly effect: string;
    readonly permission_groups: readonly { readonly name: string }[];
  }[],
):
  | { readonly ok: true; readonly permissionNames: readonly string[] }
  | { readonly ok: false; readonly offendingName: string } {
  const names: string[] = [];
  for (const policy of policies) {
    if (policy.effect !== "allow") {
      return { ok: false, offendingName: `effect:${policy.effect}` };
    }
    for (const group of policy.permission_groups) {
      if (!isReadOnlyGroupName(group.name)) {
        return { ok: false, offendingName: group.name };
      }
      names.push(group.name);
    }
  }
  if (names.length === 0) {
    return { ok: false, offendingName: "empty_permission_groups" };
  }
  return { ok: true, permissionNames: names };
}

async function fetchTokenStatus(
  token: string,
  fetchFn: typeof fetch,
): Promise<
  | { readonly ok: true; readonly tokenId: string }
  | { readonly ok: false; readonly result: CloudflareTokenVerificationResult }
> {
  const res = await fetchFn(`${CF_API_BASE}/user/tokens/verify`, {
    headers: cfHeaders(token),
  });
  if (!res.ok) {
    return {
      ok: false,
      result: {
        ok: false,
        code: "invalid_token",
        message: "Cloudflare rejected this API token.",
      },
    };
  }
  const parsed = VerifyTokenSchema.safeParse(await safeReadJson(res));
  if (!parsed.success || !parsed.data.success || !parsed.data.result) {
    return {
      ok: false,
      result: {
        ok: false,
        code: "invalid_token",
        message: "Unexpected response while verifying Cloudflare token.",
      },
    };
  }
  if (parsed.data.result.status !== "active") {
    return {
      ok: false,
      result: {
        ok: false,
        code: "inactive_token",
        message: `Token status is ${parsed.data.result.status}, expected active.`,
      },
    };
  }
  return { ok: true, tokenId: parsed.data.result.id };
}

function extractPolicies(json: unknown) {
  const parsed = TokenDetailSchema.safeParse(json);
  if (!parsed.success || !parsed.data.success) {
    return null;
  }
  const policies = parsed.data.result?.policies;
  return policies && policies.length > 0 ? policies : null;
}

function unverifiableScope(message: string): {
  readonly ok: false;
  readonly result: CloudflareTokenVerificationResult;
} {
  return {
    ok: false,
    result: { ok: false, code: "unverifiable_scope", message },
  };
}

async function fetchAndValidatePolicies(
  token: string,
  tokenId: string,
  fetchFn: typeof fetch,
): Promise<
  | { readonly ok: true; readonly permissionNames: readonly string[] }
  | { readonly ok: false; readonly result: CloudflareTokenVerificationResult }
> {
  const res = await fetchFn(
    `${CF_API_BASE}/user/tokens/${encodeURIComponent(tokenId)}`,
    { headers: cfHeaders(token) },
  );
  if (!res.ok) {
    return unverifiableScope(
      "Cannot inspect token permissions; create the token from the read-only template.",
    );
  }
  const policies = extractPolicies(await safeReadJson(res));
  if (!policies) {
    return unverifiableScope(
      "Token policies could not be verified as read-only.",
    );
  }
  const checked = inspectPolicies(policies);
  if (!checked.ok) {
    return {
      ok: false,
      result: {
        ok: false,
        code: "write_scope_rejected",
        message: `Rejected write-capable permission: ${checked.offendingName}. CloudWarden only accepts read-only Cloudflare tokens.`,
      },
    };
  }
  return { ok: true, permissionNames: checked.permissionNames };
}

/**
 * Verifies a Cloudflare API Token is active, strictly read-only, and can read the target account.
 * Fails closed when policies cannot be verified or contain any write/edit scope (ADR 0005).
 */
export async function verifyReadOnlyCloudflareToken(
  token: string,
  accountId: string,
  fetchFn: typeof fetch = fetch,
): Promise<CloudflareTokenVerificationResult> {
  const status = await fetchTokenStatus(token, fetchFn);
  if (!status.ok) {
    return status.result;
  }

  const policyCheck = await fetchAndValidatePolicies(
    token,
    status.tokenId,
    fetchFn,
  );
  if (!policyCheck.ok) {
    return policyCheck.result;
  }

  const accountRes = await fetchFn(
    `${CF_API_BASE}/accounts/${encodeURIComponent(accountId)}`,
    { headers: cfHeaders(token) },
  );
  if (!accountRes.ok) {
    return {
      ok: false,
      code: "account_inaccessible",
      message: "Token cannot read the specified Cloudflare account ID.",
    };
  }

  return {
    ok: true,
    tokenId: status.tokenId,
    permissionNames: policyCheck.permissionNames,
  };
}
