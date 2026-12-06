import { z } from "zod";

const CF_API_BASE = "https://api.cloudflare.com/client/v4";

interface ReadOnlyPermissionSpec {
  readonly key: string;
  readonly type: "read";
  readonly canonicalNames: readonly string[];
}

const READONLY_PERMISSION_SPECS: readonly ReadOnlyPermissionSpec[] = [
  {
    key: "account_analytics",
    type: "read",
    canonicalNames: ["Account Analytics Read"],
  },
  {
    key: "workers_scripts",
    type: "read",
    canonicalNames: ["Workers Scripts Read"],
  },
  {
    key: "d1",
    type: "read",
    canonicalNames: ["D1 Read"],
  },
  {
    key: "workers_kv_storage",
    type: "read",
    canonicalNames: ["Workers KV Storage Read"],
  },
  {
    key: "workers_r2",
    type: "read",
    canonicalNames: ["Workers R2 Storage Read", "Workers R2 Read"],
  },
  {
    key: "billing",
    type: "read",
    canonicalNames: ["Billing Read"],
  },
  {
    key: "api_tokens",
    type: "read",
    canonicalNames: ["API Tokens Read", "Account API Tokens Read"],
  },
];

const EXTRA_ALLOWED_READONLY_NAMES: readonly string[] = [
  "Account Settings Read",
];

const ALLOWED_READONLY_GROUP_NAMES: ReadonlySet<string> = new Set([
  ...READONLY_PERMISSION_SPECS.flatMap((spec) => spec.canonicalNames),
  ...EXTRA_ALLOWED_READONLY_NAMES,
].map((name) => name.toLowerCase()));

export function buildCloudflareReadOnlyTokenDeepLink(): string {
  const groups = READONLY_PERMISSION_SPECS.map(({ key, type }) => ({
    key,
    type,
  }));
  const params = new URLSearchParams({
    permissionGroupKeys: JSON.stringify(groups),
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

type TokenScopeKind = "user" | "account";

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
            }),
          ),
        }),
      ),
    })
    .optional(),
});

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

function isAllowedReadOnlyGroupName(name: string): boolean {
  return ALLOWED_READONLY_GROUP_NAMES.has(name.trim().toLowerCase());
}

const PermissionCatalogSchema = z.object({
  success: z.boolean(),
  result: z
    .array(
      z.object({
        id: z.string(),
        name: z.string(),
      }),
    )
    .optional(),
  result_info: z
    .object({
      total_count: z.number().optional(),
    })
    .optional(),
});

function permissionCatalogUrl(
  scope: TokenScopeKind,
  accountId: string,
  page: number,
): string {
  const base =
    scope === "account"
      ? `${CF_API_BASE}/accounts/${encodeURIComponent(accountId)}/tokens/permission_groups`
      : `${CF_API_BASE}/user/tokens/permission_groups`;
  return `${base}?page=${page}&per_page=50`;
}

async function fetchPermissionCatalog(
  token: string,
  accountId: string,
  scope: TokenScopeKind,
  fetchFn: typeof fetch,
): Promise<ReadonlyMap<string, string> | null> {
  const namesById = new Map<string, string>();
  for (let page = 1; page <= 20; page += 1) {
    const res = await fetchFn(permissionCatalogUrl(scope, accountId, page), {
      headers: cfHeaders(token),
    });
    if (!res.ok) {
      return null;
    }
    const parsed = PermissionCatalogSchema.safeParse(await safeReadJson(res));
    if (!parsed.success || !parsed.data.success || !parsed.data.result) {
      return null;
    }
    for (const group of parsed.data.result) {
      namesById.set(group.id, group.name);
    }
    const total = parsed.data.result_info?.total_count ?? namesById.size;
    if (parsed.data.result.length === 0 || namesById.size >= total) {
      return namesById;
    }
  }
  return null;
}

function inspectPolicies(
  policies: readonly {
    readonly effect: string;
    readonly permission_groups: readonly { readonly id: string }[];
  }[],
  catalogNamesById: ReadonlyMap<string, string>,
):
  | { readonly ok: true; readonly permissionNames: readonly string[] }
  | { readonly ok: false; readonly offendingName: string } {
  const names: string[] = [];
  for (const policy of policies) {
    if (policy.effect !== "allow") {
      return { ok: false, offendingName: `effect:${policy.effect}` };
    }
    for (const group of policy.permission_groups) {
      const catalogName = catalogNamesById.get(group.id);
      if (!catalogName || !isAllowedReadOnlyGroupName(catalogName)) {
        return { ok: false, offendingName: catalogName ?? group.id };
      }
      names.push(catalogName);
    }
  }
  if (names.length === 0) {
    return { ok: false, offendingName: "empty_permission_groups" };
  }
  return { ok: true, permissionNames: names };
}

type TokenEndpointCheck =
  | { readonly ok: true; readonly tokenId: string; readonly scope: TokenScopeKind }
  | {
      readonly ok: false;
      readonly retryable: boolean;
      readonly result: CloudflareTokenVerificationResult;
    };

async function verifyTokenAtEndpoint(
  url: string,
  token: string,
  scope: TokenScopeKind,
  fetchFn: typeof fetch,
): Promise<TokenEndpointCheck> {
  const res = await fetchFn(url, { headers: cfHeaders(token) });
  if (!res.ok) {
    return {
      ok: false,
      retryable: true,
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
      retryable: true,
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
      retryable: false,
      result: {
        ok: false,
        code: "inactive_token",
        message: `Token status is ${parsed.data.result.status}, expected active.`,
      },
    };
  }
  return { ok: true, tokenId: parsed.data.result.id, scope };
}

async function fetchTokenStatus(
  token: string,
  accountId: string,
  fetchFn: typeof fetch,
): Promise<
  | { readonly ok: true; readonly tokenId: string; readonly scope: TokenScopeKind }
  | { readonly ok: false; readonly result: CloudflareTokenVerificationResult }
> {
  const userCheck = await verifyTokenAtEndpoint(
    `${CF_API_BASE}/user/tokens/verify`,
    token,
    "user",
    fetchFn,
  );
  if (userCheck.ok || !userCheck.retryable) {
    return userCheck;
  }
  const accountUrl = `${CF_API_BASE}/accounts/${encodeURIComponent(accountId)}/tokens/verify`;
  return verifyTokenAtEndpoint(accountUrl, token, "account", fetchFn);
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

function buildTokenDetailUrl(
  tokenId: string,
  accountId: string,
  scope: TokenScopeKind,
): string {
  const encodedId = encodeURIComponent(tokenId);
  if (scope === "account") {
    return `${CF_API_BASE}/accounts/${encodeURIComponent(accountId)}/tokens/${encodedId}`;
  }
  return `${CF_API_BASE}/user/tokens/${encodedId}`;
}

async function fetchAndValidatePolicies(
  token: string,
  tokenId: string,
  accountId: string,
  scope: TokenScopeKind,
  fetchFn: typeof fetch,
): Promise<
  | { readonly ok: true; readonly permissionNames: readonly string[] }
  | { readonly ok: false; readonly result: CloudflareTokenVerificationResult }
> {
  const res = await fetchFn(buildTokenDetailUrl(tokenId, accountId, scope), {
    headers: cfHeaders(token),
  });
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
  const catalog = await fetchPermissionCatalog(token, accountId, scope, fetchFn);
  if (!catalog) {
    return unverifiableScope(
      "Cannot load Cloudflare permission groups to verify read-only scope.",
    );
  }
  const checked = inspectPolicies(policies, catalog);
  if (!checked.ok) {
    return {
      ok: false,
      result: {
        ok: false,
        code: "write_scope_rejected",
        message: `Rejected non-allowlisted permission: ${checked.offendingName}. CloudWarden only accepts read-only Cloudflare tokens.`,
      },
    };
  }
  return { ok: true, permissionNames: checked.permissionNames };
}

export async function verifyReadOnlyCloudflareToken(
  token: string,
  accountId: string,
  fetchFn: typeof fetch = fetch,
): Promise<CloudflareTokenVerificationResult> {
  const status = await fetchTokenStatus(token, accountId, fetchFn);
  if (!status.ok) {
    return status.result;
  }

  const policyCheck = await fetchAndValidatePolicies(
    token,
    status.tokenId,
    accountId,
    status.scope,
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
