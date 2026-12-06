export interface AiMessage {
  readonly role: "system" | "user" | "assistant" | "tool";
  readonly content: string;
  readonly tool_call_id?: string;
}

export interface AiCompletionRequest {
  readonly incident_id: string;
  readonly messages: readonly AiMessage[];
  readonly max_tool_rounds: number;
}

export interface AiCompletionResult {
  readonly content: string;
  readonly estimated_cost_usd: number;
  readonly tool_rounds_used: number;
}

export interface DailyBudgetStatus {
  readonly date_utc: string;
  readonly spent_usd: number;
  readonly cap_usd: number;
  readonly tripped: boolean;
}

/**
 * Port for Cloudflare AI Gateway with hard per-incident tool-loop and daily USD caps (ADR 0004).
 */
export interface AiGatewayPort {
  getDailyBudgetStatus(): Promise<DailyBudgetStatus>;
  complete(request: AiCompletionRequest): Promise<AiCompletionResult>;
}
