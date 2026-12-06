import { z } from "zod";
import { decodeBase64Url, encodeBase64Url } from "./crypto.js";

export const SESSION_COOKIE_NAME = "cw_session";
export const SESSION_TTL_SECONDS = 60 * 60 * 12;
export const OAUTH_STATE_COOKIE_NAME = "cw_oauth_state";
export const OAUTH_STATE_TTL_SECONDS = 600;
const MIN_SECRET_LENGTH = 32;

const SessionPayloadSchema = z.strictObject({
  tenant_id: z.string().min(1),
  github_user_id: z.string().min(1),
  github_login: z.string().min(1),
  sv: z.number().int().positive(),
  exp: z.number().int().positive(),
});

export type SessionPayload = z.infer<typeof SessionPayloadSchema>;

const SignedOAuthStateSchema = z.strictObject({
  nonce: z.string().min(16),
  provider: z.string().min(1),
  redirect_to: z.string().min(1),
  exp: z.number().int().positive(),
});

export type SignedOAuthStatePayload = z.infer<typeof SignedOAuthStateSchema>;

async function importHmacKey(secret: string): Promise<CryptoKey> {
  if (secret.length < MIN_SECRET_LENGTH) {
    throw new Error(
      `SESSION_SIGNING_SECRET must be at least ${MIN_SECRET_LENGTH} characters`,
    );
  }
  return crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"],
  );
}

async function signMessage(message: string, secret: string): Promise<string> {
  const key = await importHmacKey(secret);
  const sig = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(message),
  );
  return encodeBase64Url(new Uint8Array(sig));
}

async function verifyMessage(
  message: string,
  signatureB64Url: string,
  secret: string,
): Promise<boolean> {
  try {
    const key = await importHmacKey(secret);
    const sig = decodeBase64Url(signatureB64Url);
    return await crypto.subtle.verify(
      "HMAC",
      key,
      sig,
      new TextEncoder().encode(message),
    );
  } catch {
    return false;
  }
}

export async function createSessionToken(
  payload: SessionPayload,
  secret: string,
): Promise<string> {
  const validated = SessionPayloadSchema.parse(payload);
  const payloadB64 = encodeBase64Url(
    new TextEncoder().encode(JSON.stringify(validated)),
  );
  const signature = await signMessage(payloadB64, secret);
  return `${payloadB64}.${signature}`;
}

function parseJsonPayload<T>(
  payloadB64: string,
  schema: z.ZodType<T>,
): T | null {
  try {
    const raw = new TextDecoder().decode(decodeBase64Url(payloadB64));
    const parsed = schema.safeParse(JSON.parse(raw));
    return parsed.success ? parsed.data : null;
  } catch {
    return null;
  }
}

function splitSignedToken(token: string): readonly [string, string] | null {
  const parts = token.split(".");
  return parts.length === 2 ? (parts as [string, string]) : null;
}

function hasValidSecret(secret: string | undefined): secret is string {
  return typeof secret === "string" && secret.length >= MIN_SECRET_LENGTH;
}

async function verifySignedPayload<T>(
  token: string,
  secret: string | undefined,
  prefix: string,
  schema: z.ZodType<T>,
): Promise<T | null> {
  if (!hasValidSecret(secret)) {
    return null;
  }
  const split = splitSignedToken(token);
  if (!split) {
    return null;
  }
  const [payloadB64, sigB64] = split;
  const validSig = await verifyMessage(`${prefix}${payloadB64}`, sigB64, secret);
  return validSig ? parseJsonPayload(payloadB64, schema) : null;
}

export async function verifySessionToken(
  token: string,
  secret: string | undefined,
  nowSeconds = Math.floor(Date.now() / 1000),
): Promise<SessionPayload | null> {
  const payload = await verifySignedPayload(
    token,
    secret,
    "",
    SessionPayloadSchema,
  );
  return payload && payload.exp > nowSeconds ? payload : null;
}

export async function createSignedOAuthState(
  payload: SignedOAuthStatePayload,
  secret: string,
): Promise<string> {
  const validated = SignedOAuthStateSchema.parse(payload);
  const payloadB64 = encodeBase64Url(
    new TextEncoder().encode(JSON.stringify(validated)),
  );
  const signature = await signMessage(`oauth_state:${payloadB64}`, secret);
  return `${payloadB64}.${signature}`;
}

export async function verifySignedOAuthState(
  token: string,
  expectedProvider: string,
  secret: string | undefined,
  nowSeconds = Math.floor(Date.now() / 1000),
): Promise<SignedOAuthStatePayload | null> {
  const payload = await verifySignedPayload(
    token,
    secret,
    "oauth_state:",
    SignedOAuthStateSchema,
  );
  const active =
    payload && payload.provider === expectedProvider && payload.exp > nowSeconds;
  return active ? payload : null;
}

export async function deriveCsrfToken(
  sessionToken: string,
  secret: string,
): Promise<string> {
  return signMessage(`csrf:${sessionToken}`, secret);
}

export async function verifyCsrfToken(
  sessionToken: string,
  candidate: string,
  secret: string,
): Promise<boolean> {
  if (!candidate) {
    return false;
  }
  return verifyMessage(`csrf:${sessionToken}`, candidate, secret);
}

export function readCookieValue(
  request: Request,
  cookieName: string,
): string | null {
  const header = request.headers.get("cookie");
  if (!header) {
    return null;
  }
  for (const part of header.split(";")) {
    const [name, ...rest] = part.trim().split("=");
    if (name === cookieName) {
      return rest.join("=") || null;
    }
  }
  return null;
}

export function readSessionCookie(request: Request): string | null {
  return readCookieValue(request, SESSION_COOKIE_NAME);
}

export function buildSessionSetCookieHeader(
  token: string,
  maxAgeSeconds: number,
  isSecure: boolean,
): string {
  const base = `${SESSION_COOKIE_NAME}=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${maxAgeSeconds}`;
  return isSecure ? `${base}; Secure` : base;
}

export function buildClearSessionCookieHeader(isSecure: boolean): string {
  const base = `${SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0`;
  return isSecure ? `${base}; Secure` : base;
}

export function buildOAuthStateSetCookieHeader(
  token: string,
  maxAgeSeconds: number,
  isSecure: boolean,
): string {
  const base = `${OAUTH_STATE_COOKIE_NAME}=${token}; HttpOnly; SameSite=Lax; Path=/auth/github/callback; Max-Age=${maxAgeSeconds}`;
  return isSecure ? `${base}; Secure` : base;
}

export function buildClearOAuthStateCookieHeader(isSecure: boolean): string {
  const base = `${OAUTH_STATE_COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/auth/github/callback; Max-Age=0`;
  return isSecure ? `${base}; Secure` : base;
}
