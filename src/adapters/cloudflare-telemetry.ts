import { z } from "zod";
import type {
  AnalyticsEngineQueryResult,
  CloudflareTelemetryPort,
  D1UsagePoint,
  TimeWindow,
  WorkerUsagePoint,
} from "../ports/cloudflare-telemetry.js";

const CF_GRAPHQL_URL = "https://api.cloudflare.com/client/v4/graphql";
const CF_API_BASE = "https://api.cloudflare.com/client/v4";

const WORKERS_USAGE_QUERY = `
query WorkersUsage($accountTag: String!, $since: Time!, $until: Time!, $scripts: [String!]) {
  viewer {
    accounts(filter: { accountTag: $accountTag }) {
      workersInvocationsAdaptive(
        limit: 1000
        filter: { datetime_geq: $since, datetime_leq: $until, scriptName_in: $scripts }
      ) {
        dimensions { scriptName }
        sum { requests errors subrequests cpuTimeUs }
      }
    }
  }
}`;

const D1_USAGE_QUERY = `
query D1Usage($accountTag: String!, $sinceDate: Date!, $untilDate: Date!) {
  viewer {
    accounts(filter: { accountTag: $accountTag }) {
      d1AnalyticsAdaptiveGroups(
        limit: 1000
        filter: { date_geq: $sinceDate, date_leq: $untilDate }
      ) {
        dimensions { databaseId }
        sum { rowsRead rowsWritten readQueries writeQueries }
      }
    }
  }
}`;

const WorkerGroupSchema = z.object({
  dimensions: z.object({ scriptName: z.string().min(1) }),
  sum: z.object({
    requests: z.number().nonnegative().default(0),
    errors: z.number().nonnegative().default(0),
    subrequests: z.number().nonnegative().default(0),
    cpuTimeUs: z.number().nonnegative().default(0),
  }),
});

const WorkerGraphQlSchema = z.object({
  data: z
    .object({
      viewer: z.object({
        accounts: z.array(
          z.object({
            workersInvocationsAdaptive: z.array(WorkerGroupSchema).default([]),
          }),
        ),
      }),
    })
    .nullable(),
  errors: z.array(z.object({ message: z.string() })).optional(),
});

const D1GroupSchema = z.object({
  dimensions: z.object({ databaseId: z.string().min(1) }),
  sum: z.object({
    rowsRead: z.number().nonnegative().default(0),
    rowsWritten: z.number().nonnegative().default(0),
    readQueries: z.number().nonnegative().default(0),
    writeQueries: z.number().nonnegative().default(0),
  }),
});

const D1GraphQlSchema = z.object({
  data: z
    .object({
      viewer: z.object({
        accounts: z.array(
          z.object({
            d1AnalyticsAdaptiveGroups: z.array(D1GroupSchema).default([]),
          }),
        ),
      }),
    })
    .nullable(),
  errors: z.array(z.object({ message: z.string() })).optional(),
});

const AeCellSchema = z.union([z.string(), z.number(), z.null()]);

const AeResponseSchema = z.object({
  data: z.array(z.record(z.string(), AeCellSchema)).default([]),
  rows: z.number().int().nonnegative().default(0),
});

const SELECT_ONLY_PATTERN = /^\s*SELECT\b/i;
const FORBIDDEN_SQL_PATTERN =
  /(;|\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|TRUNCATE|GRANT|REVOKE|ATTACH|DETACH)\b)/i;

/**
 * Enforces read-only SELECT-only Analytics Engine SQL (ADR 0001).
 */
export function assertReadOnlyAnalyticsSql(sql: string): void {
  const trimmed = sql.trim();
  if (!SELECT_ONLY_PATTERN.test(trimmed) || FORBIDDEN_SQL_PATTERN.test(trimmed)) {
    throw new Error("Analytics Engine SQL must be a single read-only SELECT statement");
  }
}

function toUtcDate(iso: string): string {
  return iso.slice(0, 10);
}

interface WorkerAccumulator {
  readonly script_name: string;
  readonly requests: number;
  readonly errors: number;
  readonly cpu_time_us: number;
  readonly subrequests: number;
}

function addWorkerPoint(
  prev: WorkerAccumulator | undefined,
  g: z.infer<typeof WorkerGroupSchema>,
): WorkerAccumulator {
  if (!prev) {
    return {
      script_name: g.dimensions.scriptName,
      requests: g.sum.requests,
      errors: g.sum.errors,
      cpu_time_us: g.sum.cpuTimeUs,
      subrequests: g.sum.subrequests,
    };
  }
  return {
    script_name: prev.script_name,
    requests: prev.requests + g.sum.requests,
    errors: prev.errors + g.sum.errors,
    cpu_time_us: prev.cpu_time_us + g.sum.cpuTimeUs,
    subrequests: prev.subrequests + g.sum.subrequests,
  };
}

function mergeWorkerGroups(
  groups: readonly z.infer<typeof WorkerGroupSchema>[],
): readonly WorkerUsagePoint[] {
  const byScript = new Map<string, WorkerAccumulator>();
  for (const g of groups) {
    const name = g.dimensions.scriptName;
    byScript.set(name, addWorkerPoint(byScript.get(name), g));
  }
  return [...byScript.values()].map((acc) => ({
    script_name: acc.script_name,
    requests: acc.requests,
    errors: acc.errors,
    cpu_time_ms: Math.round(acc.cpu_time_us / 1000),
    subrequests: acc.subrequests,
  }));
}

function addD1Point(
  prev: D1UsagePoint | undefined,
  g: z.infer<typeof D1GroupSchema>,
): D1UsagePoint {
  if (!prev) {
    return {
      database_name: g.dimensions.databaseId,
      rows_read: g.sum.rowsRead,
      rows_written: g.sum.rowsWritten,
      read_queries: g.sum.readQueries,
      write_queries: g.sum.writeQueries,
    };
  }
  return {
    database_name: prev.database_name,
    rows_read: prev.rows_read + g.sum.rowsRead,
    rows_written: prev.rows_written + g.sum.rowsWritten,
    read_queries: prev.read_queries + g.sum.readQueries,
    write_queries: prev.write_queries + g.sum.writeQueries,
  };
}

function mergeD1Groups(
  groups: readonly z.infer<typeof D1GroupSchema>[],
  allowedNames: readonly string[],
): readonly D1UsagePoint[] {
  const allowSet = new Set(allowedNames);
  const byDb = new Map<string, D1UsagePoint>();
  for (const g of groups) {
    const id = g.dimensions.databaseId;
    if (allowSet.size > 0 && !allowSet.has(id)) {
      continue;
    }
    byDb.set(id, addD1Point(byDb.get(id), g));
  }
  return [...byDb.values()];
}

function assertNoGraphQlErrors(
  errors: readonly { readonly message: string }[] | undefined,
): void {
  if (errors && errors.length > 0) {
    throw new Error(
      `Cloudflare GraphQL error: ${errors.map((e) => e.message).join("; ")}`,
    );
  }
}

export class CloudflareTelemetryAdapter implements CloudflareTelemetryPort {
  readonly #apiToken: string;
  readonly #fetch: typeof fetch;

  constructor(apiToken: string, fetchFn: typeof fetch = fetch) {
    this.#apiToken = apiToken;
    this.#fetch = fetchFn;
  }

  async #postGraphQl(
    query: string,
    variables: Record<string, unknown>,
  ): Promise<unknown> {
    const res = await this.#fetch(CF_GRAPHQL_URL, {
      method: "POST",
      headers: {
        authorization: `Bearer ${this.#apiToken}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ query, variables }),
    });
    if (!res.ok) {
      throw new Error(`Cloudflare GraphQL request failed (${res.status})`);
    }
    return res.json();
  }

  async fetchWorkerUsage(
    accountId: string,
    scriptNames: readonly string[],
    window: TimeWindow,
  ): Promise<readonly WorkerUsagePoint[]> {
    if (scriptNames.length === 0) {
      return [];
    }
    const raw = await this.#postGraphQl(WORKERS_USAGE_QUERY, {
      accountTag: accountId,
      since: window.sinceIso,
      until: window.untilIso,
      scripts: [...scriptNames],
    });
    const parsed = WorkerGraphQlSchema.parse(raw);
    assertNoGraphQlErrors(parsed.errors);
    const groups =
      parsed.data?.viewer.accounts[0]?.workersInvocationsAdaptive ?? [];
    return mergeWorkerGroups(groups);
  }

  async fetchD1Usage(
    accountId: string,
    databaseNames: readonly string[],
    window: TimeWindow,
  ): Promise<readonly D1UsagePoint[]> {
    if (databaseNames.length === 0) {
      return [];
    }
    const raw = await this.#postGraphQl(D1_USAGE_QUERY, {
      accountTag: accountId,
      sinceDate: toUtcDate(window.sinceIso),
      untilDate: toUtcDate(window.untilIso),
    });
    const parsed = D1GraphQlSchema.parse(raw);
    assertNoGraphQlErrors(parsed.errors);
    const groups =
      parsed.data?.viewer.accounts[0]?.d1AnalyticsAdaptiveGroups ?? [];
    return mergeD1Groups(groups, databaseNames);
  }

  async queryAnalyticsEngineSql(
    accountId: string,
    sql: string,
  ): Promise<AnalyticsEngineQueryResult> {
    assertReadOnlyAnalyticsSql(sql);
    const res = await this.#fetch(
      `${CF_API_BASE}/accounts/${encodeURIComponent(accountId)}/analytics_engine/sql`,
      {
        method: "POST",
        headers: {
          authorization: `Bearer ${this.#apiToken}`,
          "content-type": "text/plain; charset=utf-8",
        },
        body: sql,
      },
    );
    if (!res.ok) {
      throw new Error(
        `Cloudflare Analytics Engine SQL failed (${res.status})`,
      );
    }
    const parsed = AeResponseSchema.parse(await res.json());
    return {
      rows: parsed.data,
      rows_read: parsed.rows,
    };
  }
}
