export interface GitHubFileContent {
  readonly path: string;
  readonly content: string;
  readonly sha: string;
}

export interface GitHubCommitSummary {
  readonly sha: string;
  readonly message: string;
  readonly author: string;
  readonly authored_at: string;
  readonly url: string;
}

export interface CreateIssueInput {
  readonly repo: string;
  readonly title: string;
  readonly body: string;
  readonly labels?: readonly string[];
}

export interface CreateDraftPrInput {
  readonly repo: string;
  readonly base_branch: string;
  readonly head_branch: string;
  readonly title: string;
  readonly body: string;
  readonly files: readonly { readonly path: string; readonly content: string }[];
}

export interface GitHubWriteResult {
  readonly number: number;
  readonly url: string;
}

/**
 * Scoped GitHub App port for pull-only Target Config reads, commit correlation,
 * and human-approved GitOps writes (ADR 0001 & ADR 0003).
 */
export interface GitHubAppPort {
  readFile(
    repo: string,
    path: string,
    ref: string,
  ): Promise<GitHubFileContent | null>;

  listRecentCommits(
    repo: string,
    ref: string,
    limit: number,
  ): Promise<readonly GitHubCommitSummary[]>;

  createIssue(input: CreateIssueInput): Promise<GitHubWriteResult>;

  createDraftPr(input: CreateDraftPrInput): Promise<GitHubWriteResult>;
}
