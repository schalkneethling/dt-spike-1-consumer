// Worst-case cost from the caps and the published prices.
//
// Each input token is billed as an uncached input token, a cache write, or a
// cache read. The probe uses the 5-minute cache, whose write price is the
// highest of the three, so every input token is priced as a cache write.
// Input and output are each bounded by the smaller of "every request hits its
// per-request ceiling" and the cumulative cap the loop enforces.

const PER_MILLION = 1_000_000;

/**
 * @param {{ model: string, caps: { maxRequests: number, maxTokensPerRequest: number,
 *   inputCeilingPerRequest: number, maxInputTokens: number, maxOutputTokens: number } }} step
 * @param {Record<string, { cacheWrite5m: number, output: number, longPromptThreshold: number }>} prices
 */
export function worstCaseCost(step, prices) {
  const price = prices[step.model];
  if (!price) {
    throw new Error(`No price for model ${step.model}`);
  }
  const { caps } = step;
  if (caps.inputCeilingPerRequest > price.longPromptThreshold) {
    throw new Error(
      `${step.model}: the per-request input ceiling (${caps.inputCeilingPerRequest}) is above the ${price.longPromptThreshold}-token price threshold`,
    );
  }
  const inputTokens = Math.min(
    caps.maxRequests * caps.inputCeilingPerRequest,
    caps.maxInputTokens,
  );
  const outputTokens = Math.min(
    caps.maxRequests * caps.maxTokensPerRequest,
    caps.maxOutputTokens,
  );
  const dollars =
    (inputTokens * price.cacheWrite5m + outputTokens * price.output) /
    PER_MILLION;
  return { inputTokens, outputTokens, dollars };
}

/** @param {number} dollars */
export function formatDollars(dollars) {
  return `$${dollars.toFixed(4)}`;
}
