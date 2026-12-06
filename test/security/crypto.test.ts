import { describe, expect, it } from "vitest";
import {
  buildConnectionAad,
  decryptSecret,
  encodeBase64,
  encryptSecret,
} from "../../src/security/crypto.js";
import {
  createSessionToken,
  deriveCsrfToken,
  verifyCsrfToken,
  verifySessionToken,
} from "../../src/security/session.js";

const MASTER_KEY_A = encodeBase64(new Uint8Array(32).fill(7));
const MASTER_KEY_B = encodeBase64(new Uint8Array(32).fill(9));
const SESSION_SECRET = "s".repeat(40);

describe("AES-256-GCM secret encryption", () => {
  it("encrypts and decrypts roundtrip with tenant-scoped AAD", async () => {
    const aad = buildConnectionAad("ten_1", "cloudflare", 1);
    const envelope = await encryptSecret("cf-secret-token", MASTER_KEY_A, aad);

    expect(envelope.ciphertextB64).not.toContain("cf-secret-token");
    expect(envelope.keyVersion).toBe(1);

    const plaintext = await decryptSecret(envelope, MASTER_KEY_A, aad);
    expect(plaintext).toBe("cf-secret-token");
  });

  it("rejects decryption when ciphertext is transplanted to another tenant (AAD mismatch)", async () => {
    const aadTenantA = buildConnectionAad("ten_a", "slack", 1);
    const aadTenantB = buildConnectionAad("ten_b", "slack", 1);
    const envelope = await encryptSecret("xoxb-secret", MASTER_KEY_A, aadTenantA);

    await expect(
      decryptSecret(envelope, MASTER_KEY_A, aadTenantB),
    ).rejects.toThrow();
  });

  it("rejects decryption with wrong master key or invalid key length", async () => {
    const aad = buildConnectionAad("ten_1", "github", 1);
    const envelope = await encryptSecret("gh-install-secret", MASTER_KEY_A, aad);

    await expect(decryptSecret(envelope, MASTER_KEY_B, aad)).rejects.toThrow();
    await expect(
      encryptSecret("x", encodeBase64(new Uint8Array(16)), aad),
    ).rejects.toThrow(/32 bytes/);
  });
});

describe("Signed session cookies and CSRF tokens", () => {
  it("signs and verifies valid session tokens and rejects expired or tampered ones", async () => {
    const token = await createSessionToken(
      {
        tenant_id: "ten_abc",
        github_user_id: "42",
        github_login: "brandon-wsc",
        sv: 1,
        exp: 2000,
      },
      SESSION_SECRET,
    );

    const valid = await verifySessionToken(token, SESSION_SECRET, 1500);
    expect(valid).toEqual({
      tenant_id: "ten_abc",
      github_user_id: "42",
      github_login: "brandon-wsc",
      sv: 1,
      exp: 2000,
    });

    // Expired
    expect(await verifySessionToken(token, SESSION_SECRET, 2000)).toBeNull();
    // Tampered
    expect(
      await verifySessionToken(`${token}x`, SESSION_SECRET, 1500),
    ).toBeNull();
    // Short secret fails closed
    expect(await verifySessionToken(token, "too-short", 1500)).toBeNull();
  });

  it("derives and verifies session-bound CSRF tokens", async () => {
    const tokenA = await createSessionToken(
      {
        tenant_id: "ten_a",
        github_user_id: "1",
        github_login: "a",
        sv: 1,
        exp: 9999,
      },
      SESSION_SECRET,
    );
    const tokenB = await createSessionToken(
      {
        tenant_id: "ten_b",
        github_user_id: "2",
        github_login: "b",
        sv: 1,
        exp: 9999,
      },
      SESSION_SECRET,
    );

    const csrfA = await deriveCsrfToken(tokenA, SESSION_SECRET);
    expect(await verifyCsrfToken(tokenA, csrfA, SESSION_SECRET)).toBe(true);
    expect(await verifyCsrfToken(tokenB, csrfA, SESSION_SECRET)).toBe(false);
    expect(await verifyCsrfToken(tokenA, "", SESSION_SECRET)).toBe(false);
  });
});
