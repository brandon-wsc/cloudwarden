import type { ChannelKind } from "../domain/types.js";
import type { ChannelAdapter } from "./types.js";

/**
 * Maps channel kinds (e.g. "slack", "whatsapp") to their ChannelAdapter.
 * Keeps webhook routing and outbound notifications transport-agnostic (ADR 0002).
 */
export class ChannelRegistry {
  readonly #adapters = new Map<ChannelKind, ChannelAdapter>();

  register(adapter: ChannelAdapter): this {
    this.#adapters.set(adapter.channelKind, adapter);
    return this;
  }

  get(kind: ChannelKind): ChannelAdapter | undefined {
    return this.#adapters.get(kind);
  }

  listKinds(): readonly ChannelKind[] {
    return [...this.#adapters.keys()];
  }
}
