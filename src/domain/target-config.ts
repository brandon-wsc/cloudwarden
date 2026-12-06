import { z } from "zod";
import type { TargetRegistryEntry } from "./types.js";

const SECRET_KEY_PATTERN =
  /(secret|token|password|passwd|api[_-]?key|private[_-]?key|credential)/i;

const targetIdSchema = z
  .string()
  .min(1)
  .max(64)
  .regex(/^[a-z0-9][a-z0-9-]*$/, "target_id must be a lowercase slug");

const analyticsEngineDatasetSchema = z.strictObject({
  dataset: z.string().min(1),
  description: z.string().min(1).optional(),
  dimensions: z.array(z.string().min(1)).default([]),
  metrics: z.array(z.string().min(1)).default([]),
});

const budgetsSchema = z.strictObject({
  monthly_usd_limit: z.number().positive().optional(),
  daily_usd_limit: z.number().positive().optional(),
  warn_at_percent: z.number().min(1).max(100).default(80),
  critical_at_percent: z.number().min(1).max(100).default(95),
});

const telemetrySchema = z.strictObject({
  workers: z.array(z.string().min(1)).default([]),
  d1_databases: z.array(z.string().min(1)).default([]),
  vectorize_indexes: z.array(z.string().min(1)).default([]),
  analytics_engine: z.array(analyticsEngineDatasetSchema).default([]),
  crons: z.array(z.string().min(1)).default([]),
});

export const targetConfigSchema = z
  .strictObject({
    schema_version: z.literal(1),
    target_id: targetIdSchema,
    plan: z.enum(["free", "paid"]),
    budgets: budgetsSchema.default({
      warn_at_percent: 80,
      critical_at_percent: 95,
    }),
    telemetry: telemetrySchema.default({
      workers: [],
      d1_databases: [],
      vectorize_indexes: [],
      analytics_engine: [],
      crons: [],
    }),
    protected_paths: z.array(z.string().min(1)).default([]),
    rate_card_overrides: z.record(z.string().min(1), z.number().nonnegative()).optional(),
  })
  .refine(
    (cfg) => cfg.budgets.warn_at_percent <= cfg.budgets.critical_at_percent,
    {
      message: "budgets.warn_at_percent must be <= budgets.critical_at_percent",
      path: ["budgets", "warn_at_percent"],
    },
  );

export type TargetConfig = z.infer<typeof targetConfigSchema>;

export type TargetConfigParseResult =
  | { readonly ok: true; readonly config: TargetConfig }
  | { readonly ok: false; readonly errors: readonly string[] };

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function findSecretKeysInObject(
  record: Record<string, unknown>,
  prefix: string,
): string[] {
  const hits: string[] = [];
  for (const [key, nested] of Object.entries(record)) {
    const path = prefix ? `${prefix}.${key}` : key;
    if (SECRET_KEY_PATTERN.test(key)) {
      hits.push(path);
    }
    hits.push(...findSecretLikeKeys(nested, path));
  }
  return hits;
}

function findSecretLikeKeys(value: unknown, prefix = ""): string[] {
  if (Array.isArray(value)) {
    return value.flatMap((item, index) =>
      findSecretLikeKeys(item, `${prefix}[${index}]`),
    );
  }
  return isPlainObject(value) ? findSecretKeysInObject(value, prefix) : [];
}

export function parseTargetConfig(raw: unknown): TargetConfigParseResult {
  const secretKeys = findSecretLikeKeys(raw);
  if (secretKeys.length > 0) {
    return {
      ok: false,
      errors: secretKeys.map(
        (key) => `Forbidden secret-like key in cloudwarden.json: ${key}`,
      ),
    };
  }

  const parsed = targetConfigSchema.safeParse(raw);
  if (!parsed.success) {
    return {
      ok: false,
      errors: parsed.error.issues.map((issue) => {
        const path = issue.path.join(".");
        return path ? `${path}: ${issue.message}` : issue.message;
      }),
    };
  }

  return { ok: true, config: parsed.data };
}

const targetRegistryEntrySchema = z.strictObject({
  target_id: targetIdSchema,
  github_repo: z
    .string()
    .regex(/^[^/\s]+\/[^/\s]+$/, "github_repo must be owner/repo"),
  default_branch: z.string().min(1).default("main"),
  cloudflare_account_id: z.string().min(1),
});

const targetsRegistrySchema = z.array(targetRegistryEntrySchema);

export function parseTargetsRegistry(
  rawJson: string | undefined,
): readonly TargetRegistryEntry[] {
  if (!rawJson || rawJson.trim().length === 0) {
    return [];
  }
  const parsed: unknown = JSON.parse(rawJson);
  return targetsRegistrySchema.parse(parsed);
}
