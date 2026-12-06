export interface EncryptedSecretEnvelope {
  readonly ciphertextB64: string;
  readonly ivB64: string;
  readonly keyVersion: number;
}

const AES_KEY_BYTES = 32;
const AES_GCM_IV_BYTES = 12;

export function encodeBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

export function decodeBase64(encoded: string): Uint8Array {
  const binary = atob(encoded);
  return Uint8Array.from(binary, (ch) => ch.charCodeAt(0));
}

export function encodeBase64Url(bytes: Uint8Array): string {
  return encodeBase64(bytes)
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replaceAll("=", "");
}

export function decodeBase64Url(segment: string): Uint8Array {
  const padded = segment.replaceAll("-", "+").replaceAll("_", "/");
  const padLen = (4 - (padded.length % 4)) % 4;
  return decodeBase64(padded + "=".repeat(padLen));
}

export function generateRandomToken(byteLength = 32): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return encodeBase64Url(bytes);
}

/**
 * Binds ciphertext to a specific Tenant, provider, and key version via AES-GCM AAD
 * so encrypted rows cannot be transplanted across Tenants or providers.
 */
export function buildConnectionAad(
  tenantId: string,
  provider: string,
  keyVersion: number,
): string {
  return `tenant:${tenantId}|provider:${provider}|v:${keyVersion}`;
}

async function importAesGcmKey(masterKeyB64: string): Promise<CryptoKey> {
  if (!masterKeyB64) {
    throw new Error("ENCRYPTION_MASTER_KEY is not configured");
  }
  const keyBytes = decodeBase64(masterKeyB64);
  if (keyBytes.byteLength !== AES_KEY_BYTES) {
    throw new Error(
      `ENCRYPTION_MASTER_KEY must decode to ${AES_KEY_BYTES} bytes`,
    );
  }
  return crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

export async function encryptSecret(
  plaintext: string,
  masterKeyB64: string,
  aad: string,
  keyVersion = 1,
): Promise<EncryptedSecretEnvelope> {
  const key = await importAesGcmKey(masterKeyB64);
  const iv = new Uint8Array(AES_GCM_IV_BYTES);
  crypto.getRandomValues(iv);
  const encoder = new TextEncoder();
  const cipherBuffer = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData: encoder.encode(aad),
    },
    key,
    encoder.encode(plaintext),
  );
  return {
    ciphertextB64: encodeBase64(new Uint8Array(cipherBuffer)),
    ivB64: encodeBase64(iv),
    keyVersion,
  };
}

export async function decryptSecret(
  envelope: EncryptedSecretEnvelope,
  masterKeyB64: string,
  aad: string,
): Promise<string> {
  const key = await importAesGcmKey(masterKeyB64);
  const iv = decodeBase64(envelope.ivB64);
  const ciphertext = decodeBase64(envelope.ciphertextB64);
  const encoder = new TextEncoder();
  const plainBuffer = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData: encoder.encode(aad),
    },
    key,
    ciphertext,
  );
  return new TextDecoder().decode(plainBuffer);
}
