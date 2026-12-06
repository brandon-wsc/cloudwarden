import { describe, expect, it } from "vitest";
import {
  assertReadOnlyAnalyticsSql,
  CloudflareTelemetryAdapter,
} from "../../src/adapters/cloudflare-telemetry.js";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

describe("CloudflareTelemetryAdapter", () => {
  it("aggregates Worker usage from GraphQL adaptive groups", async () => {
    const mockFetch: typeof fetch = async () =>
      jsonResponse({
        data: {
          viewer: {
            accounts: [
              {
                workersInvocationsAdaptive: [
                  {
                    dimensions: { scriptName: "cardex-api" },
                    sum: {
                      requests: 1200,
                      errors: 10,
                      subrequests: 300,
                      cpuTimeUs: 50000,
                    },
                  },
                  {
                    dimensions: { scriptName: "cardex-api" },
                    sum: {
                      requests: 800,
                      errors: 5,
                      subrequests: 100,
                      cpuTimeUs: 30000,
                    },
                  },
                ],
              },
            ],
          },
        },
      });

    const adapter = new CloudflareTelemetryAdapter("cf-ro-token", mockFetch);
    const points = await adapter.fetchWorkerUsage("acct_1", ["cardex-api"], {
      sinceIso: "2026-12-06T00:00:00Z",
      untilIso: "2026-12-06T00:15:00Z",
    });

    expect(points).toEqual([
      {
        script_name: "cardex-api",
        requests: 2000,
        errors: 15,
        cpu_time_ms: 80,
        subrequests: 400,
      },
    ]);
  });

  it("filters and aggregates D1 usage points by configured database IDs", async () => {
    const mockFetch: typeof fetch = async () =>
      jsonResponse({
        data: {
          viewer: {
            accounts: [
              {
                d1AnalyticsAdaptiveGroups: [
                  {
                    dimensions: { databaseId: "cardex-db" },
                    sum: {
                      rowsRead: 4_500_000,
                      rowsWritten: 50_000,
                      readQueries: 1000,
                      writeQueries: 200,
                    },
                  },
                  {
                    dimensions: { databaseId: "unrelated-db" },
                    sum: {
                      rowsRead: 9_999_999,
                      rowsWritten: 0,
                      readQueries: 1,
                      writeQueries: 0,
                    },
                  },
                ],
              },
            ],
          },
        },
      });

    const adapter = new CloudflareTelemetryAdapter("cf-ro-token", mockFetch);
    const points = await adapter.fetchD1Usage("acct_1", ["cardex-db"], {
      sinceIso: "2026-12-06T00:00:00Z",
      untilIso: "2026-12-06T00:15:00Z",
    });

    expect(points).toHaveLength(1);
    expect(points[0]?.database_name).toBe("cardex-db");
    expect(points[0]?.rows_read).toBe(4_500_000);
  });

  it("enforces SELECT-only Analytics Engine SQL fail-closed", async () => {
    expect(() =>
      assertReadOnlyAnalyticsSql("SELECT count() AS events FROM cardex_usage"),
    ).not.toThrow();
    expect(() =>
      assertReadOnlyAnalyticsSql("DROP TABLE cardex_usage"),
    ).toThrow(/read-only SELECT/);
    expect(() =>
      assertReadOnlyAnalyticsSql("SELECT 1; DELETE FROM cardex_usage"),
    ).toThrow(/read-only SELECT/);

    const mockFetch: typeof fetch = async () =>
      jsonResponse({ data: [{ events: 42 }], rows: 1 });
    const adapter = new CloudflareTelemetryAdapter("cf-ro-token", mockFetch);
    const res = await adapter.queryAnalyticsEngineSql(
      "acct_1",
      "SELECT count() AS events FROM cardex_usage",
    );
    expect(res).toEqual({ rows: [{ events: 42 }], rows_read: 1 });
  });
});
