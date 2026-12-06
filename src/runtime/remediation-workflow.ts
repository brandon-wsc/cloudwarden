import {
  WorkflowEntrypoint,
  type WorkflowEvent,
  type WorkflowStep,
} from "cloudflare:workers";
import type { Env } from "../env.js";

export interface RemediationWorkflowParams {
  readonly incident_id: string;
  readonly proposal_id: string;
  readonly target_id: string;
}

/**
 * Cloudflare Workflow skeleton enforcing two-step human approval via
 * step.waitForEvent before any GitHub write executes (ADR 0001).
 * Full GitOps execution lands in PR 3.
 */
export class RemediationWorkflow extends WorkflowEntrypoint<
  Env,
  RemediationWorkflowParams
> {
  override async run(
    event: WorkflowEvent<RemediationWorkflowParams>,
    step: WorkflowStep,
  ): Promise<{ readonly status: "scaffold"; readonly proposal_id: string }> {
    const { proposal_id } = event.payload;
    await step.do("record-scaffold-run", async () => ({
      proposal_id,
      status: "awaiting_implementation",
    }));
    return { status: "scaffold", proposal_id };
  }
}
