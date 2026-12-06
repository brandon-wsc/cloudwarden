import { z } from "zod";
import { estimateUsageCost, loadDefaultRateCard } from "../domain/rate-card.js";
import type { TargetRegistryEntry } from "../domain/types.js";

export interface ToolContext {
  readonly targets: readonly TargetRegistryEntry[];
}

export interface ToolDefinition<TInput extends z.ZodType = z.ZodType> {
  readonly name: string;
  readonly description: string;
  readonly inputSchema: TInput;
  execute(
    input: z.infer<TInput>,
    context: ToolContext,
  ): Promise<unknown>;
}

export interface ToolDescriptor {
  readonly name: string;
  readonly description: string;
  readonly inputSchema: Record<string, unknown>;
}

/**
 * Single source of truth for Shared FinOps / AIOps tools.
 * Both internal Incident triage and the stateless /mcp surface consume this registry (ADR 0002).
 */
export class ToolRegistry {
  readonly #tools = new Map<string, ToolDefinition>();

  register<TInput extends z.ZodType>(tool: ToolDefinition<TInput>): this {
    this.#tools.set(tool.name, tool as unknown as ToolDefinition);
    return this;
  }

  listDescriptors(): readonly ToolDescriptor[] {
    return [...this.#tools.values()].map((tool) => ({
      name: tool.name,
      description: tool.description,
      inputSchema: z.toJSONSchema(tool.inputSchema) as Record<string, unknown>,
    }));
  }

  async invoke(
    name: string,
    rawInput: unknown,
    context: ToolContext,
  ): Promise<unknown> {
    const tool = this.#tools.get(name);
    if (!tool) {
      throw new Error(`Unknown tool: ${name}`);
    }
    const parsedInput = tool.inputSchema.parse(rawInput);
    return tool.execute(parsedInput, context);
  }
}

const listTargetsInputSchema = z.strictObject({});

const estimateCostInputSchema = z.strictObject({
  metric: z.string().min(1),
  observed_units: z.number().nonnegative(),
  plan: z.enum(["free", "paid"]),
});

export function createDefaultToolRegistry(): ToolRegistry {
  const registry = new ToolRegistry();

  registry.register({
    name: "list_targets",
    description:
      "List monitored Cloudflare Targets configured in CloudWarden (excludes secrets and raw account IDs).",
    inputSchema: listTargetsInputSchema,
    async execute(_input, context) {
      return {
        targets: context.targets.map((entry) => ({
          target_id: entry.target_id,
          github_repo: entry.github_repo,
          default_branch: entry.default_branch,
        })),
      };
    },
  });

  registry.register({
    name: "estimate_rate_card_cost",
    description:
      "Estimate Cloudflare Developer Platform USD cost and quota percentage using the versioned Rate Card.",
    inputSchema: estimateCostInputSchema,
    async execute(input) {
      return estimateUsageCost(input, loadDefaultRateCard());
    },
  });

  return registry;
}
