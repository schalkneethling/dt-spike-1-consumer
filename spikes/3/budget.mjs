// Request and token accounting for one probe step. The step's caps are hard:
// a request is sent only when the worst case of that request still fits.

/**
 * @param {{ maxRequests: number, maxTokensPerRequest: number, inputCeilingPerRequest: number,
 *   inputOverheadReserve: number, maxInputTokens: number, maxOutputTokens: number,
 *   maxRetries: number }} caps
 * @param {{ billable?: boolean }} [options]  `billable: false` counts requests only,
 *   for the model lookups, which carry no tokens.
 */
export function createBudget(caps, { billable = true } = {}) {
  const state = {
    caps,
    billable,
    requests: 0,
    inputTokens: 0,
    outputTokens: 0,
    // Set when a response reports more input tokens than the per-request
    // ceiling, which means the byte-based pre-send check was wrong.
    ceilingExceeded: false,
  };

  return {
    state,
    /** @returns {{ ok: true } | { ok: false, reason: string }} */
    canSend() {
      if (state.requests >= caps.maxRequests) {
        return { ok: false, reason: `request cap of ${caps.maxRequests} reached` };
      }
      if (!billable) {
        return { ok: true };
      }
      if (state.ceilingExceeded) {
        return { ok: false, reason: "a response reported more input tokens than the per-request ceiling" };
      }
      if (state.inputTokens + caps.inputCeilingPerRequest > caps.maxInputTokens) {
        return { ok: false, reason: `input token cap of ${caps.maxInputTokens} would be exceeded` };
      }
      if (state.outputTokens + caps.maxTokensPerRequest > caps.maxOutputTokens) {
        return { ok: false, reason: `output token cap of ${caps.maxOutputTokens} would be exceeded` };
      }
      return { ok: true };
    },
    /** The largest JSON body, in bytes, the probe will send. */
    maxBodyBytes() {
      return caps.inputCeilingPerRequest - caps.inputOverheadReserve;
    },
    /**
     * Counts one sent request. A response with `usage` is charged what it
     * reports; any other outcome is charged the per-request worst case,
     * because the probe cannot prove it was not billed.
     * @param {{ input_tokens?: number, output_tokens?: number,
     *   cache_creation_input_tokens?: number, cache_read_input_tokens?: number } | null} usage
     */
    settle(usage) {
      state.requests += 1;
      if (!billable) {
        return;
      }
      if (usage && typeof usage.input_tokens === "number") {
        const input =
          usage.input_tokens +
          (usage.cache_creation_input_tokens ?? 0) +
          (usage.cache_read_input_tokens ?? 0);
        state.inputTokens += input;
        state.outputTokens += usage.output_tokens ?? 0;
        if (input > caps.inputCeilingPerRequest) {
          state.ceilingExceeded = true;
        }
      } else {
        state.inputTokens += caps.inputCeilingPerRequest;
        state.outputTokens += caps.maxTokensPerRequest;
      }
    },
  };
}
