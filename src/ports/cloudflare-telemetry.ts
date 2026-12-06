export interface TimeWindow {
  readonly sinceIso: string;
  readonly untilIso: string;
}

export interface WorkerUsagePoint {
  readonly script_name: string;
  readonly requests: number;
  readonly errors: number;
  readonly cpu_time_ms: number;
  readonly subrequests: number;
}

export interface D1UsagePoint {
  readonly database_name: string;
  readonly rows_read: number;
  readonly rows_written: number;
  readonly read_queries: number;
  readonly write_queries: number;
}

export interface AnalyticsEngineRow {
  readonly [column: string]: string | number | null;
}

export interface AnalyticsEngineQueryResult {
  readonly rows: readonly AnalyticsEngineRow[];
  readonly rows_read: number;
}

/**
 * Read-only port for Cloudflare GraphQL Analytics and Analytics Engine SQL.
 * Enforces ADR 0001 (read-only telemetry) and ADR 0003 (custom datasets such as cardex_usage).
 */
export interface CloudflareTelemetryPort {
  fetchWorkerUsage(
    accountId: string,
    scriptNames: readonly string[],
    window: TimeWindow,
  ): Promise<readonly WorkerUsagePoint[]>;

  fetchD1Usage(
    accountId: string,
    databaseNames: readonly string[],
    window: TimeWindow,
  ): Promise<readonly D1UsagePoint[]>;

  queryAnalyticsEngineSql(
    accountId: string,
    sql: string,
  ): Promise<AnalyticsEngineQueryResult>;
}
