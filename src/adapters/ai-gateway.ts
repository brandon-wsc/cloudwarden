import { z } from "zod";
import type { AiBudgetGuard, BudgetEvaluation } from "../ai/budget-guard.js";
import type {
  AiCompletionRequest,
  AiCompletionResult,
  AiGatewayPort,
  AiMessage,
  DailyBudgetStatus,
} from "../ports/ai-gateway.js";
import type { ToolContext, ToolRegistry } from "../tools/registry.js";

export const MAX_HARD_TOOL_ROUNDS = 8;
const DEFAULT_MODEL = "openai/gpt-4o-mini";
const FALLBACK_COST_PER_CALL_USD = 0.01;
const PROMPT_USD_PER_MILLION = 0.15;
const COMPLETION_USD_PER_MILLION = 0.6;

export class AiBudgetExhaustedError extends Error {
  readonly status: BudgetEvaluation;

  constructor(status: BudgetEvaluation) {
    super(
      `AI daily budget cap reached (${status.reason ?? "cap_reached"}: tenant $${status.tenant_spent_usd.toFixed(4)}/$${status.tenant_cap_usd.toFixed(2)}, global $${status.global_spent_usd.toFixed(4)}/$${status.global_cap_usd.toFixed(2)})`,
    );
    this.name = "AiBudgetExhaustedError";
    this.status = status;
  }
}

export interface AiGatewayClientConfig {
  readonly gatewayUrl: string;
  readonly gatewayToken: string;
  readonly model?: string;
  readonly budgetGuard: AiBudgetGuard;
  readonly toolRegistry?: ToolRegistry;
  readonly toolContext?: ToolContext;
  readonly fetchFn?: typeof fetch;
}

const toolCallSchema = z.object({
  id: z.string().min(1),
  function: z.object({
    name: z.string().min(1),
    arguments: z.string(),
  }),
});

const completionResponseSchema = z.object({
  choices: z
    .array(
      z.object({
        message: z.object({
          content: z.string().nullable().optional(),
          tool_calls: z.array(toolCallSchema).optional(),
        }),
      }),
    )
    .min(1),
  usage: z
    .object({
      prompt_tokens: z.number().nonnegative().optional(),
      completion_tokens: z.number().nonnegative().optional(),
    })
    .optional(),
});

type ParsedToolCall = z.infer<typeof toolCallSchema>;

interface WireMessage {
  readonly role: "system" | "user" | "assistant" | "tool";
  readonly content: string | null;
  readonly tool_call_id?: string;
  readonly tool_calls?: readonly {
    readonly id: string;
    readonly type: "function";
    readonly function: { readonly name: string; readonly arguments: string };
  }[];
}

function estimateCallCostUsd(
  usage: z.infer<typeof completionResponseSchema>["usage"],
): number {
  if (!usage) {
    return FALLBACK_COST_PER_CALL_USD;
  }
  const promptTokens = usage.prompt_tokens ?? 0;
  const completionTokens = usage.completion_tokens ?? 0;
  if (promptTokens === 0 && completionTokens === 0) {
    return FALLBACK_COST_PER_CALL_USD;
  }
  const promptCost = (promptTokens / 1_000_000) * PROMPT_USD_PER_MILLION;
  const completionCost =
    (completionTokens / 1_000_000) * COMPLETION_USD_PER_MILLION;
  return Number((promptCost + completionCost).toFixed(6));
}

function buildGatewayEndpoint(baseUrl: string): string {
  const trimmed = baseUrl.replace(/\/+$/, "");
  if (trimmed.endsWith("/chat/completions")) {
    return trimmed;
  }
  return `${trimmed}/chat/completions`;
}

function toWireMessages(messages: readonly AiMessage[]): WireMessage[] {
  return messages.map((message) => ({
    role: message.role,
    content: message.content,
    ...(message.tool_call_id ? { tool_call_id: message.tool_call_id } : {}),
  }));
}

function buildOpenAiTools(
  registry: ToolRegistry | undefined,
): readonly Record<string, unknown>[] | undefined {
  if (!registry) {
    return undefined;
  }
  const descriptors = registry.listDescriptors();
  if (descriptors.length === 0) {
    return undefined;
  }
  return descriptors.map((tool) => ({
    type: "function",
    function: {
      name: tool.name,
      description: tool.description,
      parameters: tool.inputSchema,
    },
  }));
}

function clampToolRounds(requested: number): number {
  if (!Number.isFinite(requested) || requested < 0) {
    return 0;
  }
  return Math.min(Math.floor(requested), MAX_HARD_TOOL_ROUNDS);
}

async function executeSingleToolCall(
  call: ParsedToolCall,
  registry: ToolRegistry,
  context: ToolContext,
): Promise<WireMessage> {
  try {
    const rawArgs: unknown = call.function.arguments
      ? JSON.parse(call.function.arguments)
      : {};
    const result = await registry.invoke(call.function.name, rawArgs, context);
    return {
      role: "tool",
      tool_call_id: call.id,
      content: JSON.stringify(result),
    };
  } catch (error) {
    return {
      role: "tool",
      tool_call_id: call.id,
      content: JSON.stringify({
        error: error instanceof Error ? error.message : String(error),
      }),
    };
  }
}

/**
 * Cloudflare AI Gateway client enforcing hard per-incident tool-loop limits
 * and daily per-Tenant + global USD budget caps (ADR 0004 & ADR 0005).
 */
export class CloudflareAiGatewayClient implements AiGatewayPort {
  readonly #endpoint: string;
  readonly #token: string;
  readonly #model: string;
  readonly #budgetGuard: AiBudgetGuard;
  readonly #toolRegistry: ToolRegistry | undefined;
  readonly #toolContext: ToolContext;
  readonly #fetch: typeof fetch;

  constructor(config: AiGatewayClientConfig) {
    this.#endpoint = buildGatewayEndpoint(config.gatewayUrl);
    this.#token = config.gatewayToken;
    this.#model = config.model ?? DEFAULT_MODEL;
    this.#budgetGuard = config.budgetGuard;
    this.#toolRegistry = config.toolRegistry;
    this.#toolContext = config.toolContext ?? { targets: [] };
    this.#fetch = config.fetchFn ?? fetch;
  }

  getDailyBudgetStatus(): Promise<DailyBudgetStatus> {
    return this.#budgetGuard.evaluate();
  }

  #canRunToolRound(toolRoundsUsed: number, maxToolRounds: number): boolean {
    return toolRoundsUsed < maxToolRounds && Boolean(this.#toolRegistry);
  }

  async complete(request: AiCompletionRequest): Promise<AiCompletionResult> {
    const maxToolRounds = clampToolRounds(request.max_tool_rounds);
    const messages = toWireMessages(request.messages);
    let totalCostUsd = 0;
    let toolRoundsUsed = 0;

    while (true) {
      const round = await this.#runCompletionRound(
        messages,
        toolRoundsUsed < maxToolRounds,
      );
      totalCostUsd = Number((totalCostUsd + round.costUsd).toFixed(6));

      if (!round.toolCalls?.length) {
        return {
          content: round.content,
          estimated_cost_usd: totalCostUsd,
          tool_rounds_used: toolRoundsUsed,
        };
      }

      if (!this.#canRunToolRound(toolRoundsUsed, maxToolRounds)) {
        return {
          content:
            round.content ||
            `Stopped after reaching the per-incident tool round cap (${maxToolRounds}).`,
          estimated_cost_usd: totalCostUsd,
          tool_rounds_used: toolRoundsUsed,
        };
      }

      toolRoundsUsed += 1;
      await this.#appendToolResults(messages, round.content, round.toolCalls);
    }
  }

  async #assertWithinBudget(): Promise<void> {
    const budget = await this.#budgetGuard.evaluate();
    if (budget.tripped) {
      throw new AiBudgetExhaustedError(budget);
    }
  }

  async #runCompletionRound(
    messages: readonly WireMessage[],
    allowTools: boolean,
  ): Promise<{
    readonly content: string;
    readonly costUsd: number;
    readonly toolCalls?: readonly ParsedToolCall[];
  }> {
    await this.#assertWithinBudget();
    const tools = allowTools ? buildOpenAiTools(this.#toolRegistry) : undefined;
    const response = await this.#fetch(this.#endpoint, {
      method: "POST",
      headers: {
        authorization: `Bearer ${this.#token}`,
        "content-type": "application/json; charset=utf-8",
      },
      body: JSON.stringify({
        model: this.#model,
        messages,
        ...(tools ? { tools } : {}),
      }),
    });

    if (!response.ok) {
      throw new Error(`AI Gateway request failed with status ${response.status}`);
    }

    const parsed = completionResponseSchema.parse(await response.json());
    const costUsd = estimateCallCostUsd(parsed.usage);
    await this.#budgetGuard.recordSpend(costUsd);

    const choice = parsed.choices[0]!.message;
    return {
      content: choice.content ?? "",
      costUsd,
      ...(choice.tool_calls ? { toolCalls: choice.tool_calls } : {}),
    };
  }

  async #appendToolResults(
    messages: WireMessage[],
    assistantContent: string,
    toolCalls: readonly ParsedToolCall[],
  ): Promise<void> {
    messages.push({
      role: "assistant",
      content: assistantContent || null,
      tool_calls: toolCalls.map((call) => ({
        id: call.id,
        type: "function",
        function: call.function,
      })),
    });

    for (const call of toolCalls) {
      messages.push(
        await executeSingleToolCall(call, this.#toolRegistry!, this.#toolContext),
      );
    }
  }
}
