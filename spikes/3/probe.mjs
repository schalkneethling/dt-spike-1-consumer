#!/usr/bin/env node
// Issue 3 probe: a plain-`fetch` Messages API tool loop with structured
// findings on Claude Haiku 5.5 and Claude Sonnet 5.5, authenticated through
// Workload Identity Federation (WIF). There is no API key: inside a GitHub
// Actions job with `id-token: write`, the probe fetches a GitHub JWT,
// exchanges it for a short-lived access token, and sends that as a bearer
// token (wif.mjs).
//
// Usage (see docs/spikes/3-messages-tool-loop.md, "Owner steps"):
//   node spikes/3/probe.mjs                       print the plan and worst-case cost, send nothing
//   node spikes/3/probe.mjs --live                run inside a workflow against api.anthropic.com
//   node spikes/3/probe.mjs --live --mode refusal fetch the JWT, print its claims, attempt the
//                                                 exchange, record the answer; no Messages call
//   node spikes/3/probe.mjs --base-url http://127.0.0.1:PORT
//                                                 send to a local stub (ACTIONS_ID_TOKEN_REQUEST_URL
//                                                 must point at a loopback host too)
// Options:
//   --mode <full|refusal>  default full
//   --only <steps>         full mode: comma-separated subset of models, haiku-loop, sonnet-loop,
//                          sonnet-forced-tool-choice, refresh (the exchange always runs)
//   --record-dir <dir>     where request and response pairs go (default tests/fixtures/recorded/anthropic)
//   --show-body            print the first request body of each loop in full
//   --sdk-beta-headers     also send the `anthropic-beta` values the official SDK sends (config.mjs)

import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

import { createBudget } from "./budget.mjs";
import { createClient, REQUEST_TIMEOUT_MS } from "./client.mjs";
import {
  DEFAULT_BASE_URL,
  EFFORT,
  FORCED_CHOICE_CAPS,
  GITHUB_TOKEN_ENV,
  LOOP_CAPS,
  MAX_EXCHANGES,
  MAX_REFRESH_WAIT_MS,
  MAX_RETRY_WAIT_MS,
  MODELS,
  PRICES,
  REFRESH_MARGIN_MS,
  REFRESH_PING_CAPS,
} from "./config.mjs";
import { formatDollars, worstCaseCost } from "./cost.mjs";
import { FINDINGS_FORMAT } from "./findings.mjs";
import { buildRequestBody, runToolLoop } from "./loop.mjs";
import { createRecorder } from "./recorder.mjs";
import { buildUserMessage, FILE_LIST, FIXTURE_ROOT, ITEMS, RELEASE_NOTES, SYSTEM_PROMPT } from "./scenario.mjs";
import { createTools } from "./tools.mjs";
import { createWifAuth, WIF_REQUEST_TIMEOUT_MS } from "./wif.mjs";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const DEFAULT_RECORD_DIR = path.join(REPO_ROOT, "tests", "fixtures", "recorded", "anthropic");

const LOOKUP_CAPS = {
  maxRequests: 1,
  maxTokensPerRequest: 0,
  inputCeilingPerRequest: 0,
  inputOverheadReserve: 0,
  maxInputTokens: 0,
  maxOutputTokens: 0,
  maxRetries: 0,
};

/**
 * Every billable or lookup step of the full mode, in the order it runs.
 * `repeat` counts separately capped requests within a step: the refresh step
 * sends one request with the expired token and one with the new token.
 */
export const STEPS = [
  { name: "models", models: [MODELS.haiku, MODELS.sonnet], caps: LOOKUP_CAPS, billable: false, repeat: 1 },
  { name: "haiku-loop", models: [MODELS.haiku], caps: LOOP_CAPS, billable: true, repeat: 1 },
  { name: "sonnet-loop", models: [MODELS.sonnet], caps: LOOP_CAPS, billable: true, repeat: 1 },
  { name: "sonnet-forced-tool-choice", models: [MODELS.sonnet], caps: FORCED_CHOICE_CAPS, billable: true, repeat: 1 },
  { name: "refresh", models: [MODELS.haiku], caps: REFRESH_PING_CAPS, billable: true, repeat: 2 },
];

export const MODES = ["full", "refusal"];

/** @param {typeof STEPS} steps */
export function planCost(steps) {
  const perModel = {};
  let total = 0;
  const rows = [];
  for (const step of steps) {
    for (const model of step.models) {
      const requests = step.caps.maxRequests * step.repeat;
      const cost = step.billable ? worstCaseCost({ model, caps: step.caps }, PRICES).dollars * step.repeat : 0;
      total += cost;
      perModel[model] ??= { requests: 0, billableRequests: 0, dollars: 0 };
      perModel[model].requests += requests;
      if (step.billable) perModel[model].billableRequests += requests;
      perModel[model].dollars += cost;
      rows.push({ step: step.name, model, maxRequests: requests, dollars: cost });
    }
  }
  return { rows, perModel, total };
}

/**
 * The longest a run can take, from the caps and timeouts alone: every
 * attempt runs to its timeout, every retry waits the longest allowed, every
 * permitted JWT request and exchange times out, and the refresh step waits
 * the longest it will before it skips. The workflows' `timeout-minutes` must
 * stay above this (a test checks it), so a proactive refresh during a loop
 * followed by the refresh step's wait cannot get the job cancelled.
 * @param {typeof STEPS} steps
 * @param {"full" | "refusal"} mode
 */
export function worstCaseDurationMs(steps, mode) {
  let total = MAX_EXCHANGES[mode] * 2 * WIF_REQUEST_TIMEOUT_MS;
  for (const step of steps) {
    const attempts = step.caps.maxRequests * step.repeat * step.models.length;
    // Every request counts toward the cap, so at most maxRequests - 1 of them
    // follow a retry wait.
    const waits = step.caps.maxRetries > 0 ? (step.caps.maxRequests - 1) * step.repeat * step.models.length : 0;
    total += attempts * REQUEST_TIMEOUT_MS + waits * MAX_RETRY_WAIT_MS;
    if (step.name === "refresh") total += MAX_REFRESH_WAIT_MS;
  }
  return total;
}

function firstLoopBody(model) {
  return buildRequestBody({
    model,
    maxTokens: LOOP_CAPS.maxTokensPerRequest,
    effort: EFFORT[model],
    system: SYSTEM_PROMPT,
    tools: createTools({ root: FIXTURE_ROOT, fileList: FILE_LIST, releaseNotes: RELEASE_NOTES }).definitions,
    messages: [{ role: "user", content: buildUserMessage() }],
    outputFormat: FINDINGS_FORMAT,
  });
}

function pingBody() {
  return { model: MODELS.haiku, max_tokens: REFRESH_PING_CAPS.maxTokensPerRequest, messages: [{ role: "user", content: "ping" }] };
}

function printPlan(steps, { mode, baseUrl, recordDir, showBody, log }) {
  const { rows, perModel, total } = planCost(steps);
  log(`Issue 3 probe, mode ${mode}. Target: ${baseUrl}. Recordings: ${recordDir}`);
  log(
    `Authentication: Workload Identity Federation. At most ${MAX_EXCHANGES[mode]} GitHub JWT request(s) and ${MAX_EXCHANGES[mode]} exchange(s), ` +
      "both free. No token is printed or recorded; the JWT's claims are, without its signature.",
  );
  log(`Worst-case duration: ${Math.ceil(worstCaseDurationMs(steps, mode) / 60_000)} minutes.`);
  if (mode === "refusal") {
    log("Refusal mode: one JWT, one exchange, no Messages request. Worst-case cost: $0.0000.");
    return 0;
  }
  log(`Caps per loop: ${LOOP_CAPS.maxRequests} requests (retries included), max_tokens ${LOOP_CAPS.maxTokensPerRequest}, ` +
    `input ceiling ${LOOP_CAPS.inputCeilingPerRequest} tokens per request, ${LOOP_CAPS.maxInputTokens} input and ${LOOP_CAPS.maxOutputTokens} output tokens per loop.`);
  log("Steps:");
  for (const row of rows) {
    log(`  ${row.step.padEnd(26)} ${row.model.padEnd(18)} at most ${row.maxRequests} request(s)  worst case ${formatDollars(row.dollars)}`);
  }
  for (const [model, entry] of Object.entries(perModel)) {
    log(`  ${model}: at most ${entry.requests} requests (${entry.billableRequests} Messages requests), worst case ${formatDollars(entry.dollars)}`);
  }
  log(`Worst-case cost for the whole run: ${formatDollars(total)} (every input token priced as a 5-minute cache write; exchanges cost nothing).`);
  for (const step of steps.filter((entry) => entry.name.endsWith("-loop"))) {
    const body = firstLoopBody(step.models[0]);
    const json = JSON.stringify(body);
    log(`First ${step.name} request: ${Buffer.byteLength(json)} bytes; fields ${Object.keys(body).join(", ")}; ` +
      `output_config ${JSON.stringify({ effort: body.output_config.effort, format: "<findings json_schema>" })}`);
    if (showBody) log(JSON.stringify(body, null, 2));
  }
  return total;
}

function isLoopback(url) {
  if (!URL.canParse(url)) return false;
  const { hostname } = new URL(url);
  return hostname === "127.0.0.1" || hostname === "localhost" || hostname === "[::1]";
}

/** The parts of an authentication result that are safe and useful to keep. */
function authSummary(result) {
  return {
    ok: result.ok,
    stage: result.stage ?? null,
    status: result.status ?? null,
    accessToken: result.accessToken ?? null,
    expiresIn: result.expiresIn ?? null,
    tokenType: result.tokenType ?? null,
    scope: result.scope ?? null,
    error: result.error ?? result.blocked ?? result.networkError ?? null,
    retryAfterPresent: result.retryAfterPresent ?? null,
    retryAfter: result.retryAfter ?? null,
    requestId: result.requestId ?? null,
    claims: result.claims ?? null,
    ruleMatch: result.ruleMatch ?? null,
    ruleWarnings: result.ruleWarnings ?? [],
  };
}

function callSummary(result) {
  return {
    status: result.status ?? null,
    body: result.ok ? { stop_reason: result.body.stop_reason, usage: result.body.usage } : (result.body ?? result.blocked ?? result.networkError ?? null),
    retryAfterPresent: result.attempts?.[0] ? result.attempts[0].retryAfter !== null : null,
  };
}

/**
 * @param {string[]} argv
 * @param {{ env?: NodeJS.ProcessEnv, log?: (line: string) => void,
 *   clientOptions?: { fetchImpl?: typeof fetch, sleep?: (ms: number) => Promise<void>, random?: () => number, now?: () => number } }} [io]
 */
export async function main(argv, { env = process.env, log = console.log, clientOptions = {} } = {}) {
  const { values } = parseArgs({
    args: argv,
    options: {
      live: { type: "boolean", default: false },
      mode: { type: "string", default: "full" },
      "base-url": { type: "string" },
      "record-dir": { type: "string" },
      only: { type: "string" },
      "show-body": { type: "boolean", default: false },
      "sdk-beta-headers": { type: "boolean", default: false },
    },
  });
  const mode = values.mode;
  if (!MODES.includes(mode)) {
    log(`Unknown mode ${mode}; use one of ${MODES.join(", ")}.`);
    return 2;
  }
  const baseUrl = values["base-url"] ?? DEFAULT_BASE_URL;
  const recordDir = path.resolve(values["record-dir"] ?? DEFAULT_RECORD_DIR);
  const wanted = values.only ? new Set(values.only.split(",").map((name) => name.trim())) : null;
  if (wanted) {
    const unknown = [...wanted].filter((name) => !STEPS.some((step) => step.name === name));
    if (unknown.length) {
      log(`Unknown step(s): ${unknown.join(", ")}`);
      return 2;
    }
  }
  const steps = mode === "full" ? STEPS.filter((step) => !wanted || wanted.has(step.name)) : [];
  const now = clientOptions.now ?? Date.now;
  const sleep = clientOptions.sleep ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));

  printPlan(steps, { mode, baseUrl, recordDir, showBody: values["show-body"], log });

  const tokenUrl = env[GITHUB_TOKEN_ENV.url] ?? "";
  const local = isLoopback(baseUrl) && isLoopback(tokenUrl);
  if (!local && !values.live) {
    log("Dry run: nothing was sent. Add --live inside a workflow to send these requests.");
    return 0;
  }
  if (!isLoopback(baseUrl) && new URL(baseUrl).protocol !== "https:") {
    log(`Refusing to send a JWT to ${baseUrl}: only https or a loopback host is allowed.`);
    return 2;
  }
  if (!tokenUrl || !env[GITHUB_TOKEN_ENV.token]) {
    log(`${GITHUB_TOKEN_ENV.url} and ${GITHUB_TOKEN_ENV.token} are not set. Run the probe in a workflow job with "permissions: id-token: write". Nothing was sent.`);
    return 2;
  }

  const recorder = createRecorder({ dir: recordDir });
  // Every line goes through the scrubber, so no token reaches stdout.
  const safeLog = (line) => log(recorder.scrub(line));
  const auth = createWifAuth({
    env,
    baseUrl,
    recorder,
    log: safeLog,
    maxExchanges: MAX_EXCHANGES[mode],
    sdkBetaHeaders: values["sdk-beta-headers"],
    fetchImpl: clientOptions.fetchImpl,
    now,
  });
  const summary = { ranAt: new Date().toISOString(), mode, baseUrl, sdkBetaHeaders: values["sdk-beta-headers"], steps: {} };
  const finish = async (code) => {
    summary.authCounts = auth.counts;
    const file = await recorder.writeJson("summary.json", summary);
    safeLog(`Wrote ${recorder.written.length} file(s), including ${file}.`);
    safeLog(JSON.stringify(summary, null, 2));
    return code;
  };

  safeLog("Authenticating...");
  const first = await auth.authenticate("initial");
  summary.exchange = authSummary(first);

  if (mode === "refusal") {
    const refused = first.status === 401 && first.error?.error?.type === "authentication_error";
    summary.refusal = { expected: "401 authentication_error", refused };
    if (first.ok) {
      safeLog("SECURITY FINDING: the federation rule accepted a JWT it must refuse. The token was not used, printed or recorded.");
    } else if (!refused) {
      safeLog(`The exchange did not return the expected 401 (stage ${first.stage}, status ${first.status ?? "none"}).`);
    }
    return finish(refused ? 0 : 1);
  }

  if (!first.ok) {
    summary.stoppedEarly = `authentication failed at the ${first.stage} stage; no Messages request was sent`;
    safeLog(summary.stoppedEarly);
    return finish(1);
  }

  const client = createClient({ baseUrl, auth, recorder, ...clientOptions, now, sleep });

  for (const step of steps) {
    safeLog(`Running ${step.name}...`);
    if (step.name === "models") {
      summary.steps.models = {};
      for (const model of step.models) {
        const result = await client.send({
          label: `models-${model}`,
          method: "GET",
          path: `/v1/models/${model}`,
          budget: createBudget(step.caps, { billable: false }),
        });
        summary.steps.models[model] = {
          status: result.status ?? null,
          max_input_tokens: result.body?.max_input_tokens ?? null,
          max_tokens: result.body?.max_tokens ?? null,
          error: result.ok ? null : (result.body?.error ?? result.networkError ?? result.blocked),
        };
      }
      // A refused lookup is a result, not a reason to stop. The WIF reference
      // ("OAuth scopes") lists the Models API under `workspace:inference`, but
      // a 401, 403 or 404 here must not cost the loops their run: the exchange
      // already succeeded, and only a failed exchange stops the probe.
      const refused = Object.entries(summary.steps.models).filter(([, entry]) => [401, 403, 404].includes(entry.status));
      if (refused.length) {
        summary.steps.models.refused = refused.map(([model, entry]) => `${model} ${entry.status}`).join(", ");
        safeLog(`Model lookup refused (${summary.steps.models.refused}); continuing with the Messages steps.`);
      }
      continue;
    }

    if (step.name.endsWith("-loop")) {
      const model = step.models[0];
      const tools = createTools({ root: FIXTURE_ROOT, fileList: FILE_LIST, releaseNotes: RELEASE_NOTES });
      summary.steps[step.name] = await runToolLoop({
        client,
        budget: createBudget(step.caps),
        label: `loop-${model}`,
        model,
        effort: EFFORT[model],
        system: SYSTEM_PROMPT,
        tools,
        userText: buildUserMessage(),
        itemIds: ITEMS.map((item) => item.id),
        outputFormat: FINDINGS_FORMAT,
      });
      continue;
    }

    if (step.name === "sonnet-forced-tool-choice") {
      const model = step.models[0];
      const tools = createTools({ root: FIXTURE_ROOT, fileList: FILE_LIST, releaseNotes: RELEASE_NOTES });
      // The loop's first request without `output_config.format`, plus a
      // forced `tool_choice`, so a 400 can only come from `tool_choice`.
      const body = {
        ...buildRequestBody({
          model,
          maxTokens: FORCED_CHOICE_CAPS.maxTokensPerRequest,
          effort: EFFORT[model],
          system: SYSTEM_PROMPT,
          tools: tools.definitions,
          messages: [{ role: "user", content: buildUserMessage() }],
        }),
        tool_choice: { type: "tool", name: "read_release_notes" },
      };
      const result = await client.send({ label: `forced-tool-choice-${model}`, path: "/v1/messages", body, budget: createBudget(step.caps) });
      summary.steps[step.name] = {
        status: result.status ?? null,
        body: result.ok ? { stop_reason: result.body.stop_reason, content: result.body.content } : (result.body ?? result.blocked ?? result.networkError),
      };
      continue;
    }

    if (step.name === "refresh") {
      // Wait until the token held now has expired, prove it no longer works,
      // then fetch a fresh GitHub JWT, exchange it, and use the new token.
      const waitMs = Math.max(0, auth.expiresAt - now()) + REFRESH_MARGIN_MS;
      if (waitMs > MAX_REFRESH_WAIT_MS) {
        summary.steps.refresh = { skipped: `the access token expires in ${Math.round(waitMs / 1000)} s, above the ${MAX_REFRESH_WAIT_MS / 1000} s limit` };
        safeLog(`Skipping refresh: ${summary.steps.refresh.skipped}`);
        continue;
      }
      const expiredHeaders = auth.currentHeaders();
      safeLog(`Waiting ${Math.round(waitMs / 1000)} s for the access token to expire...`);
      await sleep(waitMs);
      const expired = await client.send({
        label: "refresh-expired-token",
        path: "/v1/messages",
        body: pingBody(),
        budget: createBudget(REFRESH_PING_CAPS),
        authHeaders: expiredHeaders,
      });
      const refreshed = await auth.authenticate("refresh");
      const entry = { waitedMs: waitMs, expiredTokenCall: callSummary(expired), exchange: authSummary(refreshed), newTokenCall: null };
      entry.freshJwt = refreshed.claims?.jti !== undefined && refreshed.claims.jti !== first.claims?.jti;
      if (refreshed.ok) {
        const renewed = await client.send({ label: "refresh-new-token", path: "/v1/messages", body: pingBody(), budget: createBudget(REFRESH_PING_CAPS) });
        entry.newTokenCall = callSummary(renewed);
      }
      summary.steps.refresh = entry;
    }
  }

  return finish(0);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = await main(process.argv.slice(2));
}
