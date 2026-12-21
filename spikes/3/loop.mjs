// The manual tool loop. Shapes follow the claude-api skill: append the full
// `content` of each assistant response unchanged (shared/tool-use-concepts.md,
// "Manual Agentic Loop"; this also keeps thinking blocks intact), answer every
// `tool_use` block in one user message of `tool_result` blocks in the same
// order ("Handling Tool Results"), mark failed tools with `is_error: true`, and
// check `stop_reason` before reading `content` (`end_turn`, `tool_use`,
// `max_tokens`, `refusal`; python/claude-api/README.md "Stop Reasons").

import { validateFindings } from "./findings.mjs";

/**
 * The request body for one turn. `thinking` is omitted on purpose: both models
 * then run adaptive thinking (claude-api skill, "Thinking & Effort" table).
 * `cache_control` sits on the system block, so the cached prefix is the tool
 * definitions and the system prompt (render order is tools, system, messages;
 * skill, "Prompt Caching").
 */
export function buildRequestBody({ model, maxTokens, effort, system, tools, messages, outputFormat }) {
  const body = {
    model,
    max_tokens: maxTokens,
    system: [{ type: "text", text: system, cache_control: { type: "ephemeral" } }],
    tools,
    messages,
    output_config: { effort },
  };
  if (outputFormat) {
    body.output_config.format = outputFormat;
  }
  return body;
}

function usageOf(body) {
  const usage = body?.usage ?? {};
  return {
    input_tokens: usage.input_tokens ?? null,
    output_tokens: usage.output_tokens ?? null,
    cache_creation_input_tokens: usage.cache_creation_input_tokens ?? null,
    cache_read_input_tokens: usage.cache_read_input_tokens ?? null,
  };
}

/**
 * @param {{
 *   client: ReturnType<typeof import("./client.mjs").createClient>,
 *   budget: ReturnType<typeof import("./budget.mjs").createBudget>,
 *   label: string,
 *   model: string,
 *   effort: string,
 *   system: string,
 *   tools: ReturnType<typeof import("./tools.mjs").createTools>,
 *   userText: string,
 *   itemIds: string[],
 *   outputFormat: object,
 * }} options
 */
export async function runToolLoop({ client, budget, label, model, effort, system, tools, userText, itemIds, outputFormat }) {
  const maxTokens = budget.state.caps.maxTokensPerRequest;
  /** @type {any[]} */
  const messages = [{ role: "user", content: userText }];
  const turns = [];
  const toolCalls = [];
  let firstBody = null;

  const finish = (status, extra = {}) => ({
    status,
    model,
    turns,
    toolCalls,
    requestsSent: budget.state.requests,
    tokens: { input: budget.state.inputTokens, output: budget.state.outputTokens },
    cache: {
      firstRequestCreation: turns[0]?.usage.cache_creation_input_tokens ?? null,
      secondRequestRead: turns[1]?.usage.cache_read_input_tokens ?? null,
    },
    ...extra,
  });

  for (;;) {
    const body = buildRequestBody({ model, maxTokens, effort, system, tools: tools.definitions, messages: [...messages], outputFormat });
    firstBody ??= body;
    const result = await client.send({ label, path: "/v1/messages", body, budget });
    if (!result.ok) {
      if (result.blocked) {
        return finish("cap", { reason: result.blocked, attempts: result.attempts });
      }
      return finish("http_error", {
        httpStatus: result.status ?? null,
        error: result.body ?? result.networkError,
        attempts: result.attempts,
      });
    }

    const response = result.body;
    turns.push({ kind: "loop", stopReason: response.stop_reason, usage: usageOf(response), attempts: result.attempts.length });
    messages.push({ role: "assistant", content: response.content });

    if (response.stop_reason === "tool_use") {
      const results = [];
      for (const block of response.content) {
        if (block.type !== "tool_use") continue;
        const outcome = await tools.run(block.name, block.input);
        toolCalls.push({ id: block.id, name: block.name, input: block.input, isError: outcome.isError });
        const toolResult = { type: "tool_result", tool_use_id: block.id, content: outcome.text };
        if (outcome.isError) toolResult.is_error = true;
        results.push(toolResult);
      }
      if (results.length === 0) {
        return finish("unexpected_stop", { reason: "stop_reason tool_use without a tool_use block" });
      }
      messages.push({ role: "user", content: results });
      continue;
    }

    if (response.stop_reason === "end_turn") {
      const text = response.content.filter((block) => block.type === "text").map((block) => block.text).join("");
      const validation = validateFindings(text, { itemIds, returnedPaths: tools.returnedPaths });
      await ensureCacheComparison();
      if (!validation.ok) {
        return finish("invalid_findings", { reason: validation.reason, finalText: text });
      }
      return finish("end_turn", { findings: validation.findings, dropped: validation.dropped });
    }

    if (response.stop_reason === "refusal") {
      return finish("refusal", { stopDetails: response.stop_details ?? null });
    }
    if (response.stop_reason === "max_tokens") {
      return finish("max_tokens");
    }
    return finish("unexpected_stop", { reason: `stop_reason ${response.stop_reason}` });
  }

  // When the model answers in one request, the loop has no second request to
  // show a cache read, so it sends the first request again, within the caps.
  async function ensureCacheComparison() {
    if (turns.length >= 2 || !firstBody || !budget.canSend().ok) return;
    const repeat = await client.send({ label, path: "/v1/messages", body: firstBody, budget });
    if (repeat.ok) {
      turns.push({ kind: "cache-repeat", stopReason: repeat.body.stop_reason, usage: usageOf(repeat.body), attempts: repeat.attempts.length });
    }
  }
}
