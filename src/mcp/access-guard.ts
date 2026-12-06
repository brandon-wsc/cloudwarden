export interface AccessIdentity {
  readonly email: string;
  readonly subject: string;
}

export type AccessCheckResult =
  | { readonly ok: true; readonly identity: AccessIdentity }
  | { readonly ok: false; readonly status: 401 | 503; readonly error: string };

export interface AccessTokenVerifier {
  verify(
    jwt: string,
    teamDomain: string,
    audience: string,
  ): Promise<AccessIdentity | null>;
}

export interface AccessGuardConfig {
  readonly teamDomain?: string;
  readonly audience?: string;
  readonly verifier?: AccessTokenVerifier;
}

function decodeBase64Url(segment: string): Uint8Array {
  const padded = segment.replaceAll("-", "+").replaceAll("_", "/");
  const padLen = (4 - (padded.length % 4)) % 4;
  const binary = atob(padded + "=".repeat(padLen));
  return Uint8Array.from(binary, (ch) => ch.charCodeAt(0));
}

function decodeJwtPart<T>(segment: string): T | null {
  try {
    const bytes = decodeBase64Url(segment);
    return JSON.parse(new TextDecoder().decode(bytes)) as T;
  } catch {
    return null;
  }
}

interface JwtHeader {
  readonly kid?: string;
  readonly alg?: string;
}

interface JwtPayload {
  readonly aud?: string | readonly string[];
  readonly exp?: number;
  readonly iss?: string;
  readonly sub?: string;
  readonly email?: string;
}

function isAudienceMatch(
  aud: string | readonly string[] | undefined,
  expected: string,
): boolean {
  if (typeof aud === "string") {
    return aud === expected;
  }
  return Array.isArray(aud) && aud.includes(expected);
}

function isPayloadValid(
  payload: JwtPayload,
  teamDomain: string,
  audience: string,
  nowSeconds: number,
): boolean {
  const expectedIssuer = `https://${teamDomain}`;
  const notExpired = typeof payload.exp === "number" && payload.exp > nowSeconds;
  return (
    notExpired &&
    payload.iss === expectedIssuer &&
    isAudienceMatch(payload.aud, audience) &&
    typeof payload.sub === "string"
  );
}

async function verifyRs256Signature(
  jwk: JsonWebKey,
  signingInput: string,
  signatureB64: string,
): Promise<boolean> {
  const key = await crypto.subtle.importKey(
    "jwk",
    jwk,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["verify"],
  );
  const data = new TextEncoder().encode(signingInput);
  try {
    const sig = decodeBase64Url(signatureB64);
    return await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, sig, data);
  } catch {
    return false;
  }
}

function parseJwtSegments(
  jwt: string,
): {
  readonly signingInput: string;
  readonly header: JwtHeader;
  readonly payload: JwtPayload;
  readonly sigB64: string;
} | null {
  const parts = jwt.split(".");
  if (parts.length !== 3) {
    return null;
  }
  const [headerB64, payloadB64, sigB64] = parts as [string, string, string];
  const header = decodeJwtPart<JwtHeader>(headerB64);
  const payload = decodeJwtPart<JwtPayload>(payloadB64);
  if (!header?.kid || header.alg !== "RS256" || !payload) {
    return null;
  }
  return {
    signingInput: `${headerB64}.${payloadB64}`,
    header,
    payload,
    sigB64,
  };
}

function toAccessIdentity(payload: JwtPayload): AccessIdentity {
  return { email: payload.email ?? "", subject: payload.sub ?? "" };
}

export class CloudflareAccessJwksVerifier implements AccessTokenVerifier {
  readonly #fetch: typeof fetch;

  constructor(fetchFn: typeof fetch = fetch) {
    this.#fetch = fetchFn;
  }

  async verify(
    jwt: string,
    teamDomain: string,
    audience: string,
  ): Promise<AccessIdentity | null> {
    const parsed = parseJwtSegments(jwt);
    const nowSeconds = Math.floor(Date.now() / 1000);
    if (!parsed || !isPayloadValid(parsed.payload, teamDomain, audience, nowSeconds)) {
      return null;
    }
    const jwk = await this.#fetchJwk(teamDomain, parsed.header.kid!);
    if (!jwk) {
      return null;
    }
    const valid = await verifyRs256Signature(
      jwk,
      parsed.signingInput,
      parsed.sigB64,
    );
    return valid ? toAccessIdentity(parsed.payload) : null;
  }

  async #fetchJwk(teamDomain: string, kid: string): Promise<JsonWebKey | null> {
    const response = await this.#fetch(
      `https://${teamDomain}/cdn-cgi/access/certs`,
    );
    if (!response.ok) {
      return null;
    }
    const body = (await response.json()) as {
      keys?: readonly (JsonWebKey & { kid?: string })[];
    };
    return body.keys?.find((key) => key.kid === kid) ?? null;
  }
}

function isAccessConfigured(
  config: AccessGuardConfig,
): config is AccessGuardConfig & {
  readonly teamDomain: string;
  readonly audience: string;
} {
  return Boolean(config.teamDomain && config.audience);
}

/**
 * Fail-closed Cloudflare Access guard for /mcp (ADR 0002).
 * Missing Access config -> 503; missing or invalid JWT -> 401.
 */
export async function verifyCloudflareAccess(
  request: Request,
  config: AccessGuardConfig,
): Promise<AccessCheckResult> {
  if (!isAccessConfigured(config)) {
    return {
      ok: false,
      status: 503,
      error: "cloudflare_access_not_configured",
    };
  }

  const jwt = request.headers.get("cf-access-jwt-assertion")?.trim();
  if (!jwt) {
    return { ok: false, status: 401, error: "missing_access_jwt" };
  }

  const verifier = config.verifier ?? new CloudflareAccessJwksVerifier();
  const identity = await verifier.verify(jwt, config.teamDomain, config.audience);
  return identity
    ? { ok: true, identity }
    : { ok: false, status: 401, error: "invalid_access_jwt" };
}
