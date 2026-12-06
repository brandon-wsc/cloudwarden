import { z } from "zod";
import {
  verifyReadOnlyCloudflareToken,
  type CloudflareTokenVerificationResult,
} from "./cloudflare-token.js";

export interface GithubOAuthUser {
  readonly id: string;
  readonly login: string;
  readonly name?: string;
}

export interface SlackOAuthTokenResult {
  readonly access_token: string;
  readonly team_id: string;
  readonly team_name: string;
  readonly bot_user_id: string;
  readonly scope: string;
}

export interface OAuthHttpClient {
  exchangeGithubCode(input: {
    readonly clientId: string;
    readonly clientSecret: string;
    readonly code: string;
    readonly redirectUri: string;
  }): Promise<{ readonly access_token: string }>;

  fetchGithubUser(accessToken: string): Promise<GithubOAuthUser>;

  listUserGithubInstallations(accessToken: string): Promise<readonly string[]>;

  exchangeSlackCode(input: {
    readonly clientId: string;
    readonly clientSecret: string;
    readonly code: string;
    readonly redirectUri: string;
  }): Promise<SlackOAuthTokenResult>;

  verifyCloudflareToken(
    token: string,
    accountId: string,
  ): Promise<CloudflareTokenVerificationResult>;
}

const GithubTokenSchema = z.object({
  access_token: z.string().min(1),
});

const GithubUserSchema = z.object({
  id: z.union([z.number(), z.string()]).transform(String),
  login: z.string().min(1),
  name: z.string().nullable().optional(),
});

const GithubInstallationsSchema = z.object({
  installations: z.array(
    z.object({
      id: z.union([z.number(), z.string()]).transform(String),
    }),
  ),
});

const SlackOAuthSchema = z.object({
  ok: z.literal(true),
  access_token: z.string().min(1),
  bot_user_id: z.string().default(""),
  scope: z.string().default(""),
  team: z.object({
    id: z.string().min(1),
    name: z.string().default(""),
  }),
});

export class DefaultOAuthHttpClient implements OAuthHttpClient {
  readonly #fetch: typeof fetch;

  constructor(fetchFn: typeof fetch = fetch) {
    this.#fetch = fetchFn;
  }

  async exchangeGithubCode(input: {
    readonly clientId: string;
    readonly clientSecret: string;
    readonly code: string;
    readonly redirectUri: string;
  }): Promise<{ readonly access_token: string }> {
    const res = await this.#fetch(
      "https://github.com/login/oauth/access_token",
      {
        method: "POST",
        headers: {
          accept: "application/json",
          "content-type": "application/json",
        },
        body: JSON.stringify({
          client_id: input.clientId,
          client_secret: input.clientSecret,
          code: input.code,
          redirect_uri: input.redirectUri,
        }),
      },
    );
    if (!res.ok) {
      throw new Error(`GitHub token exchange failed (${res.status})`);
    }
    return GithubTokenSchema.parse(await res.json());
  }

  async fetchGithubUser(accessToken: string): Promise<GithubOAuthUser> {
    const res = await this.#fetch("https://api.github.com/user", {
      headers: {
        authorization: `Bearer ${accessToken}`,
        accept: "application/vnd.github+json",
        "user-agent": "cloudwarden-control-plane",
      },
    });
    if (!res.ok) {
      throw new Error(`GitHub /user lookup failed (${res.status})`);
    }
    const parsed = GithubUserSchema.parse(await res.json());
    return {
      id: parsed.id,
      login: parsed.login,
      ...(parsed.name ? { name: parsed.name } : {}),
    };
  }

  async listUserGithubInstallations(
    accessToken: string,
  ): Promise<readonly string[]> {
    const res = await this.#fetch("https://api.github.com/user/installations", {
      headers: {
        authorization: `Bearer ${accessToken}`,
        accept: "application/vnd.github+json",
        "user-agent": "cloudwarden-control-plane",
      },
    });
    if (!res.ok) {
      throw new Error(`GitHub /user/installations lookup failed (${res.status})`);
    }
    const parsed = GithubInstallationsSchema.parse(await res.json());
    return parsed.installations.map((item) => item.id);
  }

  async exchangeSlackCode(input: {
    readonly clientId: string;
    readonly clientSecret: string;
    readonly code: string;
    readonly redirectUri: string;
  }): Promise<SlackOAuthTokenResult> {
    const body = new URLSearchParams({
      client_id: input.clientId,
      client_secret: input.clientSecret,
      code: input.code,
      redirect_uri: input.redirectUri,
    });
    const res = await this.#fetch("https://slack.com/api/oauth.v2.access", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: body.toString(),
    });
    if (!res.ok) {
      throw new Error(`Slack OAuth exchange failed (${res.status})`);
    }
    const parsed = SlackOAuthSchema.parse(await res.json());
    return {
      access_token: parsed.access_token,
      team_id: parsed.team.id,
      team_name: parsed.team.name || parsed.team.id,
      bot_user_id: parsed.bot_user_id,
      scope: parsed.scope,
    };
  }

  async verifyCloudflareToken(
    token: string,
    accountId: string,
  ): Promise<CloudflareTokenVerificationResult> {
    return verifyReadOnlyCloudflareToken(token, accountId, this.#fetch);
  }
}
