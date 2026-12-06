import type { Env } from "../env.js";

const LOCAL_HOSTNAMES = new Set(["localhost", "127.0.0.1", "::1"]);

function parseValidOrigin(raw: string): string | null {
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      return null;
    }
    return raw.replace(/\/+$/, "");
  } catch {
    return null;
  }
}

function isLocalOrigin(requestUrl: string): boolean {
  try {
    return LOCAL_HOSTNAMES.has(new URL(requestUrl).hostname);
  } catch {
    return false;
  }
}

function isHostedMode(env: Env): boolean {
  return Boolean(env.DB || env.ENCRYPTION_MASTER_KEY);
}

/**
 * Resolves the canonical public base URL.
 * Hosted deployments fail closed (null -> 503) when APP_BASE_URL is unset,
 * avoiding untrusted Host-header fallback for redirect_uri and Secure cookies.
 */
export function resolveBaseUrl(request: Request, env: Env): string | null {
  if (env.APP_BASE_URL) {
    return parseValidOrigin(env.APP_BASE_URL);
  }
  if (isHostedMode(env) && !isLocalOrigin(request.url)) {
    return null;
  }
  return parseValidOrigin(new URL(request.url).origin);
}
