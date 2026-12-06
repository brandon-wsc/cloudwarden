import type { Env } from "../env.js";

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

function isHostedMode(env: Env): boolean {
  return Boolean(env.DB || env.ENCRYPTION_MASTER_KEY);
}

export function resolveBaseUrl(request: Request, env: Env): string | null {
  if (env.APP_BASE_URL) {
    return parseValidOrigin(env.APP_BASE_URL);
  }
  if (isHostedMode(env)) {
    return null;
  }
  return parseValidOrigin(new URL(request.url).origin);
}
