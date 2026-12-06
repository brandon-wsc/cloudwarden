import { z } from "zod";
import type {
  CreateDraftPrInput,
  CreateIssueInput,
  GitHubAppPort,
  GitHubCommitSummary,
  GitHubFileContent,
  GitHubWriteResult,
} from "../ports/github.js";
import {
  decodeBase64,
  encodeBase64,
  encodeBase64Url,
} from "../security/crypto.js";

const GITHUB_API_BASE = "https://api.github.com";

export interface GitHubAppClientOptions {
  readonly appId: string;
  readonly privateKeyPem: string;
  readonly installationId: string;
  readonly fetchFn?: typeof fetch;
  readonly nowSeconds?: () => number;
}

const InstallationTokenSchema = z.object({
  token: z.string().min(1),
  expires_at: z.string().min(1),
});

const ContentFileSchema = z.object({
  path: z.string().min(1),
  sha: z.string().min(1),
  content: z.string(),
  encoding: z.literal("base64"),
});

const CommitListSchema = z.array(
  z.object({
    sha: z.string().min(1),
    html_url: z.string().url(),
    commit: z.object({
      message: z.string(),
      author: z
        .object({
          name: z.string().optional(),
          date: z.string().optional(),
        })
        .nullable()
        .optional(),
    }),
  }),
);

const WriteResultSchema = z.object({
  number: z.number().int().positive(),
  html_url: z.string().url(),
});

const GitRefSchema = z.object({
  object: z.object({ sha: z.string().min(1) }),
});

function pemToDerBytes(pem: string): Uint8Array {
  if (pem.includes("BEGIN RSA PRIVATE KEY")) {
    throw new Error(
      "GitHub App private key must be PKCS#8 (BEGIN PRIVATE KEY), not PKCS#1 (BEGIN RSA PRIVATE KEY)",
    );
  }
  const body = pem
    .replaceAll(/-----BEGIN [A-Z ]+-----/g, "")
    .replaceAll(/-----END [A-Z ]+-----/g, "")
    .replaceAll(/\s+/g, "");
  return decodeBase64(body);
}

/**
 * Mints a short-lived RS256 GitHub App JWT (PKCS#8 PEM key) using Web Crypto.
 */
export async function mintGitHubAppJwt(
  appId: string,
  privateKeyPem: string,
  nowSeconds = Math.floor(Date.now() / 1000),
): Promise<string> {
  const encoder = new TextEncoder();
  const headerB64 = encodeBase64Url(
    encoder.encode(JSON.stringify({ alg: "RS256", typ: "JWT" })),
  );
  const payloadB64 = encodeBase64Url(
    encoder.encode(
      JSON.stringify({
        iat: nowSeconds - 60,
        exp: nowSeconds + 540,
        iss: appId,
      }),
    ),
  );
  const signingInput = `${headerB64}.${payloadB64}`;
  const key = await crypto.subtle.importKey(
    "pkcs8",
    pemToDerBytes(privateKeyPem),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    key,
    encoder.encode(signingInput),
  );
  return `${signingInput}.${encodeBase64Url(new Uint8Array(sig))}`;
}

function hasControlOrBackslash(segment: string): boolean {
  for (let i = 0; i < segment.length; i += 1) {
    const code = segment.charCodeAt(i);
    if (code < 32 || code === 92) {
      return true;
    }
  }
  return false;
}

function assertSafeSegment(segment: string, label: string): void {
  if (
    !segment ||
    segment === "." ||
    segment === ".." ||
    hasControlOrBackslash(segment)
  ) {
    throw new Error(`Unsafe ${label} segment: ${segment}`);
  }
}

function splitRepo(repo: string): readonly [string, string] {
  const parts = repo.split("/");
  if (parts.length !== 2) {
    throw new Error(`Invalid GitHub repo format: ${repo}`);
  }
  const [owner, name] = parts as [string, string];
  assertSafeSegment(owner, "repo owner");
  assertSafeSegment(name, "repo name");
  return [owner, name];
}

function encodeSafePathSegments(rawPath: string, label: string): string {
  const trimmed = rawPath.replace(/^\/+|\/+$/g, "");
  if (!trimmed) {
    throw new Error(`Empty ${label}`);
  }
  const segments = trimmed.split("/");
  for (const segment of segments) {
    assertSafeSegment(segment, label);
  }
  return segments.map(encodeURIComponent).join("/");
}

function encodeRepoPath(filePath: string): string {
  return encodeSafePathSegments(filePath, "file path");
}

function githubHeaders(token: string): HeadersInit {
  return {
    authorization: `Bearer ${token}`,
    accept: "application/vnd.github+json",
    "x-github-api-version": "2022-11-28",
    "user-agent": "cloudwarden-control-plane",
  };
}

export class GitHubAppClient implements GitHubAppPort {
  readonly #appId: string;
  readonly #privateKeyPem: string;
  readonly #installationId: string;
  readonly #fetch: typeof fetch;
  readonly #nowSeconds: () => number;
  #cachedToken: { readonly token: string; readonly expiresAtSec: number } | null =
    null;

  constructor(options: GitHubAppClientOptions) {
    this.#appId = options.appId;
    this.#privateKeyPem = options.privateKeyPem;
    this.#installationId = options.installationId;
    this.#fetch = options.fetchFn ?? fetch;
    this.#nowSeconds =
      options.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
  }

  async #getInstallationToken(): Promise<string> {
    const now = this.#nowSeconds();
    if (this.#cachedToken && this.#cachedToken.expiresAtSec > now + 60) {
      return this.#cachedToken.token;
    }
    const jwt = await mintGitHubAppJwt(this.#appId, this.#privateKeyPem, now);
    const res = await this.#fetch(
      `${GITHUB_API_BASE}/app/installations/${encodeURIComponent(this.#installationId)}/access_tokens`,
      { method: "POST", headers: githubHeaders(jwt) },
    );
    if (!res.ok) {
      throw new Error(`GitHub installation token exchange failed (${res.status})`);
    }
    const parsed = InstallationTokenSchema.parse(await res.json());
    const expiresAtSec = Math.floor(Date.parse(parsed.expires_at) / 1000);
    this.#cachedToken = { token: parsed.token, expiresAtSec };
    return parsed.token;
  }

  async readFile(
    repo: string,
    path: string,
    ref: string,
  ): Promise<GitHubFileContent | null> {
    const [owner, name] = splitRepo(repo);
    const token = await this.#getInstallationToken();
    const url = `${GITHUB_API_BASE}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(name)}/contents/${encodeRepoPath(path)}?ref=${encodeURIComponent(ref)}`;
    const res = await this.#fetch(url, { headers: githubHeaders(token) });
    if (res.status === 404) {
      return null;
    }
    if (!res.ok) {
      throw new Error(`GitHub readFile failed (${res.status})`);
    }
    const parsed = ContentFileSchema.parse(await res.json());
    const content = new TextDecoder().decode(
      decodeBase64(parsed.content.replaceAll(/\s+/g, "")),
    );
    return { path: parsed.path, content, sha: parsed.sha };
  }

  async listRecentCommits(
    repo: string,
    ref: string,
    limit: number,
  ): Promise<readonly GitHubCommitSummary[]> {
    const [owner, name] = splitRepo(repo);
    const token = await this.#getInstallationToken();
    const clamped = Math.max(1, Math.min(limit, 50));
    const url = `${GITHUB_API_BASE}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(name)}/commits?sha=${encodeURIComponent(ref)}&per_page=${clamped}`;
    const res = await this.#fetch(url, { headers: githubHeaders(token) });
    if (!res.ok) {
      throw new Error(`GitHub listRecentCommits failed (${res.status})`);
    }
    const parsed = CommitListSchema.parse(await res.json());
    return parsed.map((item) => ({
      sha: item.sha,
      message: item.commit.message,
      author: item.commit.author?.name ?? "unknown",
      authored_at: item.commit.author?.date ?? "",
      url: item.html_url,
    }));
  }

  async createIssue(input: CreateIssueInput): Promise<GitHubWriteResult> {
    const [owner, name] = splitRepo(input.repo);
    const token = await this.#getInstallationToken();
    const res = await this.#fetch(
      `${GITHUB_API_BASE}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(name)}/issues`,
      {
        method: "POST",
        headers: {
          ...githubHeaders(token),
          "content-type": "application/json",
        },
        body: JSON.stringify({
          title: input.title,
          body: input.body,
          ...(input.labels ? { labels: [...input.labels] } : {}),
        }),
      },
    );
    if (!res.ok) {
      throw new Error(`GitHub createIssue failed (${res.status})`);
    }
    const parsed = WriteResultSchema.parse(await res.json());
    return { number: parsed.number, url: parsed.html_url };
  }

  async createDraftPr(input: CreateDraftPrInput): Promise<GitHubWriteResult> {
    const [owner, name] = splitRepo(input.repo);
    const token = await this.#getInstallationToken();
    const baseSha = await this.#fetchBranchSha(
      owner,
      name,
      input.base_branch,
      token,
    );
    await this.#createBranchRef(owner, name, input.head_branch, baseSha, token);
    for (const file of input.files) {
      await this.#putFileOnBranch(
        owner,
        name,
        input.head_branch,
        file.path,
        file.content,
        input.title,
        token,
      );
    }
    const res = await this.#fetch(
      `${GITHUB_API_BASE}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(name)}/pulls`,
      {
        method: "POST",
        headers: {
          ...githubHeaders(token),
          "content-type": "application/json",
        },
        body: JSON.stringify({
          title: input.title,
          body: input.body,
          head: input.head_branch,
          base: input.base_branch,
          draft: true,
        }),
      },
    );
    if (!res.ok) {
      throw new Error(`GitHub createDraftPr failed (${res.status})`);
    }
    const parsed = WriteResultSchema.parse(await res.json());
    return { number: parsed.number, url: parsed.html_url };
  }

  async #fetchBranchSha(
    owner: string,
    name: string,
    branch: string,
    token: string,
  ): Promise<string> {
    const encodedBranch = encodeSafePathSegments(branch, "branch name");
    const res = await this.#fetch(
      `${GITHUB_API_BASE}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(name)}/git/ref/heads/${encodedBranch}`,
      { headers: githubHeaders(token) },
    );
    if (!res.ok) {
      throw new Error(`GitHub branch ref lookup failed (${res.status})`);
    }
    return GitRefSchema.parse(await res.json()).object.sha;
  }

  async #createBranchRef(
    owner: string,
    name: string,
    branch: string,
    sha: string,
    token: string,
  ): Promise<void> {
    const res = await this.#fetch(
      `${GITHUB_API_BASE}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(name)}/git/refs`,
      {
        method: "POST",
        headers: {
          ...githubHeaders(token),
          "content-type": "application/json",
        },
        body: JSON.stringify({ ref: `refs/heads/${branch}`, sha }),
      },
    );
    if (!res.ok) {
      throw new Error(`GitHub createBranchRef failed (${res.status})`);
    }
  }

  async #putFileOnBranch(
    owner: string,
    name: string,
    branch: string,
    path: string,
    content: string,
    message: string,
    token: string,
  ): Promise<void> {
    const existing = await this.readFile(`${owner}/${name}`, path, branch);
    const res = await this.#fetch(
      `${GITHUB_API_BASE}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(name)}/contents/${encodeRepoPath(path)}`,
      {
        method: "PUT",
        headers: {
          ...githubHeaders(token),
          "content-type": "application/json",
        },
        body: JSON.stringify({
          message,
          branch,
          content: encodeBase64(new TextEncoder().encode(content)),
          ...(existing ? { sha: existing.sha } : {}),
        }),
      },
    );
    if (!res.ok) {
      throw new Error(`GitHub putFileOnBranch failed (${res.status})`);
    }
  }
}
