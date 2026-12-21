// Replays scripted exchanges through the probe against a local stub that
// plays GitHub's OIDC token endpoint, Anthropic's token exchange, and the
// Messages API, so the loop and the Workload Identity Federation (WIF) flow
// are proven before a live run. Run with:
//   node --test spikes/3/

import assert from "node:assert/strict";
import { mkdtemp, readdir, readFile, rm, symlink, writeFile, mkdir, cp } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import os from "node:os";
import path from "node:path";
import { after, before, describe, test } from "node:test";

import { createBudget } from "./budget.mjs";
import { createClient, parseRetryAfter } from "./client.mjs";
import { ANTHROPIC_VERSION, FORCED_CHOICE_CAPS, LOOP_CAPS, MODELS, PRICES, REFRESH_MARGIN_MS, REFRESH_PING_CAPS, SDK_BETA } from "./config.mjs";
import { worstCaseCost } from "./cost.mjs";
import { FINDINGS_FORMAT, validateFindings } from "./findings.mjs";
import { runToolLoop } from "./loop.mjs";
import { main, planCost, STEPS, worstCaseDurationMs } from "./probe.mjs";
import { createRecorder, REDACTED } from "./recorder.mjs";
import { buildUserMessage, FILE_LIST, FIXTURE_ROOT, ITEMS, RELEASE_NOTES, SYSTEM_PROMPT } from "./scenario.mjs";
import {
  AUTH_FAILED,
  claimsFor,
  errorResponse,
  FORCED_CHOICE_MESSAGE,
  GITHUB_TOKEN_PATH,
  message,
  startStub,
  STUB_ORGANIZATION_ID,
  STUB_RULE_ID,
  STUB_SERVICE_ACCOUNT_ID,
  STUB_WORKSPACE_ID,
  usage,
} from "./stub-server.mjs";
import { createTools } from "./tools.mjs";
import { createWifAuth, decodeJwt, ruleMatchFromClaims } from "./wif.mjs";

// A bearer token the loop tests hand to the client directly, without an
// exchange. The stub accepts it through `extraTokens`.
const ACCESS = "sk-ant-oat01-test-token-that-must-not-reach-disk";
const staticAuth = (token) => ({ headers: async () => ({ authorization: `Bearer ${token}` }) });
const HAIKU = MODELS.haiku;
const SONNET = MODELS.sonnet;

const FINDINGS = {
  findings: [
    {
      itemId: "i1",
      kind: "breaking",
      impact: "impacts",
      evidence: [{ path: "src/session-store.js", line: 16 }],
      searched: ["parse("],
      explanation: "loadSession passes reviveDates as the second argument to parse.",
      workaround: null,
    },
    {
      itemId: "i2",
      kind: "security",
      impact: "impacts",
      evidence: [{ path: "src/session-store.js", line: 16 }],
      searched: ["parse("],
      explanation: "parse now rejects __proto__ keys, which the workaround strips.",
      workaround: { path: "src/workarounds/strip-proto.js", line: 1, confidence: "high" },
    },
    {
      itemId: "i3",
      kind: "feature",
      impact: "not-applicable",
      evidence: [],
      searched: [],
      explanation: "The project does not need asynchronous serialization.",
      workaround: null,
    },
  ],
};

// The three-request loop from the plan's section 3.5: read the notes, then a
// search and a read in one turn, then the structured answer.
function fullLoopScript(model) {
  return [
    message({
      model,
      stopReason: "tool_use",
      usage: usage({ creation: 1_400 }),
      content: [
        { type: "thinking", thinking: "", signature: "stub-signature-1" },
        { type: "text", text: "Reading the release notes first." },
        { type: "tool_use", id: "toolu_01", name: "read_release_notes", input: { package: "@fixture/tiny-serializer", version: "3.0.0" } },
      ],
    }),
    message({
      model,
      stopReason: "tool_use",
      usage: usage({ read: 1_400 }),
      content: [
        { type: "thinking", thinking: "", signature: "stub-signature-2" },
        { type: "tool_use", id: "toolu_02", name: "search_code", input: { text: "parse(", paths: [], ignore_case: false } },
        { type: "tool_use", id: "toolu_03", name: "read_file", input: { path: "src/session-store.js", start_line: 11, end_line: 17 } },
      ],
    }),
    message({
      model,
      stopReason: "end_turn",
      usage: usage({ read: 1_400, output: 300 }),
      content: [{ type: "text", text: JSON.stringify(FINDINGS) }],
    }),
  ];
}

async function tempDir() {
  return mkdtemp(path.join(os.tmpdir(), "issue-3-probe-"));
}

async function filesUnder(dir) {
  const entries = await readdir(dir, { recursive: true, withFileTypes: true });
  return entries.filter((entry) => entry.isFile()).map((entry) => path.join(entry.parentPath, entry.name));
}

async function runLoopAgainst(stub, { model = HAIKU, caps = LOOP_CAPS, clientOptions = {}, recordDir } = {}) {
  const dir = recordDir ?? (await tempDir());
  const recorder = createRecorder({ dir });
  recorder.addSecret(ACCESS);
  const client = createClient({ baseUrl: stub.url, auth: staticAuth(ACCESS), recorder, sleep: async () => {}, ...clientOptions });
  const tools = createTools({ root: FIXTURE_ROOT, fileList: FILE_LIST, releaseNotes: RELEASE_NOTES });
  const budget = createBudget(caps);
  const result = await runToolLoop({
    client,
    budget,
    label: `loop-${model}`,
    model,
    effort: "medium",
    system: SYSTEM_PROMPT,
    tools,
    userText: buildUserMessage(),
    itemIds: ITEMS.map((item) => item.id),
    outputFormat: FINDINGS_FORMAT,
  });
  return { result, dir, recorder, budget };
}

describe("tool loop against the stub", () => {
  test("runs the tools in order, sends results back, and returns validated findings", async () => {
    const stub = await startStub({ extraTokens: [ACCESS], scripts: { [HAIKU]: fullLoopScript(HAIKU) } });
    try {
      const { result, dir } = await runLoopAgainst(stub);
      assert.equal(result.status, "end_turn");
      assert.equal(stub.received.length, 3);

      for (const request of stub.received) {
        assert.equal(request.headers.authorization, `Bearer ${ACCESS}`);
        assert.equal(request.headers["x-api-key"], undefined);
        assert.equal(request.headers["anthropic-version"], ANTHROPIC_VERSION);
        assert.equal(request.headers["content-type"], "application/json");
        assert.deepEqual(request.body.system[0].cache_control, { type: "ephemeral" });
        assert.deepEqual(request.body.output_config, { effort: "medium", format: FINDINGS_FORMAT });
        assert.equal(request.body.max_tokens, LOOP_CAPS.maxTokensPerRequest);
        assert.equal(request.body.thinking, undefined);
        assert.equal(request.body.tool_choice, undefined);
      }

      // Request 2 replays the first assistant turn unchanged, thinking block included.
      const second = stub.received[1].body.messages;
      assert.equal(second.length, 3);
      assert.deepEqual(second[1].content[0], { type: "thinking", thinking: "", signature: "stub-signature-1" });
      assert.deepEqual(second[2].content.map((block) => [block.type, block.tool_use_id]), [["tool_result", "toolu_01"]]);
      assert.match(second[2].content[0].content, /parse\(text, reviver\) no longer accepts/);

      // Request 3 answers both calls of turn 2 in one message, in call order.
      const third = stub.received[2].body.messages.at(-1);
      assert.equal(third.role, "user");
      assert.deepEqual(third.content.map((block) => block.tool_use_id), ["toolu_02", "toolu_03"]);
      assert.match(third.content[0].content, /src\/session-store\.js:16:   return parse\(stripProtoKeys\(raw\), reviveDates\);/);
      assert.match(third.content[1].content, /^11: export function loadSession/);
      assert.equal(third.content.some((block) => block.is_error), false);

      assert.deepEqual(result.toolCalls.map((call) => call.name), ["read_release_notes", "search_code", "read_file"]);
      assert.deepEqual(result.findings.map((finding) => finding.itemId), ["i1", "i2", "i3"]);
      assert.deepEqual(result.dropped, []);
      assert.deepEqual(result.cache, { firstRequestCreation: 1_400, secondRequestRead: 1_400 });

      const files = await filesUnder(dir);
      assert.equal(files.length, 3);
      for (const file of files) {
        const text = await readFile(file, "utf8");
        assert.equal(text.includes(ACCESS), false, `${file} holds the access token`);
        const exchange = JSON.parse(text);
        assert.equal(exchange.request.headers.authorization, REDACTED);
        assert.equal(exchange.response.status, 200);
      }
    } finally {
      await stub.close();
    }
  });

  test("stops with no findings when the response hits max_tokens", async () => {
    const stub = await startStub({
      extraTokens: [ACCESS],
      scripts: { [HAIKU]: [message({ model: HAIKU, stopReason: "max_tokens", content: [{ type: "text", text: "{\"findings\": [" }] })] },
    });
    try {
      const { result } = await runLoopAgainst(stub);
      assert.equal(result.status, "max_tokens");
      assert.equal(result.findings, undefined);
      assert.equal(stub.received.length, 1);
    } finally {
      await stub.close();
    }
  });

  test("stops on a refusal and keeps stop_details", async () => {
    const stopDetails = { type: "refusal", category: "cyber", explanation: "stub refusal" };
    const stub = await startStub({
      extraTokens: [ACCESS],
      scripts: { [SONNET]: [message({ model: SONNET, stopReason: "refusal", content: [], stopDetails })] },
    });
    try {
      const { result } = await runLoopAgainst(stub, { model: SONNET });
      assert.equal(result.status, "refusal");
      assert.deepEqual(result.stopDetails, stopDetails);
    } finally {
      await stub.close();
    }
  });

  test("does not retry a 401 and records it", async () => {
    const stub = await startStub({
      extraTokens: [ACCESS],
      scripts: { [HAIKU]: [errorResponse(401, "authentication_error", "invalid bearer token")] },
    });
    try {
      const { result, dir } = await runLoopAgainst(stub);
      assert.equal(result.status, "http_error");
      assert.equal(result.httpStatus, 401);
      assert.equal(result.error.error.type, "authentication_error");
      assert.equal(result.attempts.length, 1);
      const [file] = await filesUnder(dir);
      const exchange = JSON.parse(await readFile(file, "utf8"));
      assert.equal(exchange.response.status, 401);
      assert.equal(exchange.meta.retryAfterPresent, false);
    } finally {
      await stub.close();
    }
  });

  test("waits for retry-after in seconds on a 429, then continues", async () => {
    const waits = [];
    const script = fullLoopScript(HAIKU);
    script.unshift(errorResponse(429, "rate_limit_error", "slow down", { "retry-after": "2" }));
    const stub = await startStub({ extraTokens: [ACCESS], scripts: { [HAIKU]: script } });
    try {
      const { result, budget } = await runLoopAgainst(stub, { clientOptions: { sleep: async (ms) => waits.push(ms) } });
      assert.equal(result.status, "end_turn");
      assert.deepEqual(waits, [2_000]);
      assert.equal(result.turns[0].attempts, 2);
      assert.equal(budget.state.requests, 4, "the 429 counts toward the request cap");
    } finally {
      await stub.close();
    }
  });

  test("falls back to jittered backoff on a 429 without retry-after", async () => {
    const waits = [];
    const script = fullLoopScript(HAIKU);
    script.unshift(errorResponse(429, "rate_limit_error", "slow down"));
    const stub = await startStub({ extraTokens: [ACCESS], scripts: { [HAIKU]: script } });
    try {
      const { result } = await runLoopAgainst(stub, {
        clientOptions: { sleep: async (ms) => waits.push(ms), random: () => 0.5 },
      });
      assert.equal(result.status, "end_turn");
      assert.deepEqual(waits, [500]);
    } finally {
      await stub.close();
    }
  });

  test("gives up after the retry limit and reports the 429", async () => {
    const limited = () => errorResponse(429, "rate_limit_error", "slow down", { "retry-after": "1" });
    const stub = await startStub({ extraTokens: [ACCESS], scripts: { [HAIKU]: [limited(), limited(), limited()] } });
    try {
      const { result } = await runLoopAgainst(stub);
      assert.equal(result.status, "http_error");
      assert.equal(result.httpStatus, 429);
      assert.equal(result.attempts.length, LOOP_CAPS.maxRetries + 1);
      assert.equal(result.attempts[0].retryAfter, "1");
    } finally {
      await stub.close();
    }
  });

  test("stops at the turn cap when the model never finishes", async () => {
    const endless = () =>
      message({
        model: HAIKU,
        stopReason: "tool_use",
        content: [{ type: "tool_use", id: `toolu_${Math.random()}`, name: "read_release_notes", input: { package: "@fixture/tiny-serializer", version: "3.0.0" } }],
      });
    const stub = await startStub({ extraTokens: [ACCESS], scripts: { [HAIKU]: Array.from({ length: 20 }, endless) } });
    try {
      const { result } = await runLoopAgainst(stub);
      assert.equal(result.status, "cap");
      assert.match(result.reason, /request cap of 8/);
      assert.equal(stub.received.length, LOOP_CAPS.maxRequests);
    } finally {
      await stub.close();
    }
  });

  test("stops when a response reports more input than the per-request ceiling", async () => {
    const script = fullLoopScript(HAIKU);
    script[0].body.usage = usage({ input: LOOP_CAPS.inputCeilingPerRequest + 1 });
    const stub = await startStub({ extraTokens: [ACCESS], scripts: { [HAIKU]: script } });
    try {
      const { result } = await runLoopAgainst(stub);
      assert.equal(result.status, "cap");
      assert.match(result.reason, /more input tokens than the per-request ceiling/);
      assert.equal(stub.received.length, 1);
    } finally {
      await stub.close();
    }
  });

  test("refuses to send a body above the byte limit", async () => {
    const stub = await startStub({ extraTokens: [ACCESS], scripts: { [HAIKU]: fullLoopScript(HAIKU) } });
    try {
      const tiny = { ...LOOP_CAPS, inputCeilingPerRequest: 3_000, inputOverheadReserve: 1_000 };
      const { result } = await runLoopAgainst(stub, { caps: tiny });
      assert.equal(result.status, "cap");
      assert.match(result.reason, /above the 2000-byte limit/);
      assert.equal(stub.received.length, 0);
    } finally {
      await stub.close();
    }
  });

  test("sends the first request again when the loop ends after one request", async () => {
    const answer = () => message({ model: HAIKU, stopReason: "end_turn", usage: usage({ creation: 1_400 }), content: [{ type: "text", text: JSON.stringify({ findings: [] }) }] });
    const repeat = message({ model: HAIKU, stopReason: "end_turn", usage: usage({ read: 1_400 }), content: [{ type: "text", text: "{\"findings\": []}" }] });
    const stub = await startStub({ extraTokens: [ACCESS], scripts: { [HAIKU]: [answer(), repeat] } });
    try {
      const { result } = await runLoopAgainst(stub);
      assert.equal(result.status, "end_turn");
      assert.equal(stub.received.length, 2);
      assert.deepEqual(stub.received[1].body, stub.received[0].body);
      assert.deepEqual(result.cache, { firstRequestCreation: 1_400, secondRequestRead: 1_400 });
    } finally {
      await stub.close();
    }
  });
});

describe("retry-after parsing", () => {
  test("reads seconds and HTTP dates and ignores anything else", () => {
    const now = Date.parse("2026-12-15T10:00:00Z");
    assert.equal(parseRetryAfter("3", now), 3_000);
    assert.equal(parseRetryAfter("Tue, 15 Dec 2026 10:00:05 GMT", now), 5_000);
    assert.equal(parseRetryAfter(null, now), null);
    assert.equal(parseRetryAfter("soon", now), null);
  });
});

describe("findings validation", () => {
  test("drops unknown items and unreturned evidence, and downgrades unsupported impacts", () => {
    const text = JSON.stringify({
      findings: [
        { ...FINDINGS.findings[0], evidence: [{ path: "src/cache.js", line: 1 }] },
        { ...FINDINGS.findings[1], evidence: [] },
        { ...FINDINGS.findings[2], itemId: "i9" },
      ],
    });
    const result = validateFindings(text, { itemIds: ["i1", "i2", "i3"], returnedPaths: new Set(["src/session-store.js"]) });
    assert.equal(result.ok, true);
    assert.deepEqual(result.findings.map((finding) => [finding.itemId, finding.impact]), [["i2", "unable-to-determine"]]);
    assert.deepEqual(result.dropped.map((entry) => entry.reason), [
      "evidence path not returned by a tool: src/cache.js",
      "unknown itemId i9",
    ]);
  });

  test("rejects text that is not JSON", () => {
    assert.equal(validateFindings("not json", { itemIds: [], returnedPaths: new Set() }).ok, false);
  });
});

describe("tools", () => {
  let root;
  let outside;
  before(async () => {
    root = await tempDir();
    outside = await tempDir();
    await cp(FIXTURE_ROOT, root, { recursive: true });
    await writeFile(path.join(outside, "secret.txt"), "outside\n");
    await mkdir(path.join(root, "src"), { recursive: true });
    await symlink(path.join(outside, "secret.txt"), path.join(root, "src", "linked.js"));
  });
  after(async () => {
    await rm(root, { recursive: true, force: true });
    await rm(outside, { recursive: true, force: true });
  });

  const make = () => createTools({ root, fileList: [...FILE_LIST, "src/linked.js"], releaseNotes: RELEASE_NOTES });

  test("read_file refuses paths outside the list and long ranges", async () => {
    const tools = make();
    for (const input of [
      { path: "../package.json", start_line: 1, end_line: 2 },
      { path: "/etc/passwd", start_line: 1, end_line: 2 },
      { path: "src/not-listed.js", start_line: 1, end_line: 2 },
      { path: "src/linked.js", start_line: 1, end_line: 1 },
      { path: "src/session-store.js", start_line: 1, end_line: 81 },
      { path: "src/session-store.js", start_line: 0, end_line: 3 },
    ]) {
      const result = await tools.run("read_file", input);
      assert.equal(result.isError, true, JSON.stringify(input));
    }
    assert.equal(tools.returnedPaths.size, 0);
    const ok = await tools.run("read_file", { path: "src/cache.js", start_line: 1, end_line: 80 });
    assert.equal(ok.isError, false);
    assert.deepEqual([...tools.returnedPaths], ["src/cache.js"]);
  });

  test("search_code matches fixed strings only and allows three searches", async () => {
    const tools = make();
    assert.equal((await tools.run("search_code", { text: ".*", paths: ["src/session-store.js", "src/cache.js"], ignore_case: false })).text, "no matches");
    const hit = await tools.run("search_code", { text: "STRINGIFY", paths: ["src/cache.js"], ignore_case: true });
    assert.match(hit.text, /^src\/cache\.js:1: /);
    assert.equal((await tools.run("search_code", { text: "x", paths: ["../outside"], ignore_case: false })).isError, true);
    assert.equal((await tools.run("search_code", { text: "parse", paths: ["src/cache.js"], ignore_case: false })).isError, true, "fourth search");
    assert.equal((await make().run("search_code", { text: "outside", paths: ["src/linked.js"], ignore_case: false })).isError, true, "symbolic link");
  });

  test("read_release_notes returns only fetched notes", async () => {
    const tools = make();
    assert.equal((await tools.run("read_release_notes", { package: "@fixture/tiny-serializer", version: "3.0.0" })).isError, false);
    assert.equal((await tools.run("read_release_notes", { package: "left-pad", version: "1.0.0" })).isError, true);
    assert.equal((await tools.run("delete_file", {})).isError, true);
  });
});

describe("cost and plan", () => {
  test("worst-case cost follows the caps and the published prices", () => {
    // Haiku loop: min(8 x 20,000, 100,000) input at $0.125/MTok + min(8 x 6,000, 30,000) output at $0.50/MTok.
    assert.deepEqual(worstCaseCost({ model: HAIKU, caps: LOOP_CAPS }, PRICES), { inputTokens: 100_000, outputTokens: 30_000, dollars: 0.0275 });
    // Sonnet loop: 100,000 at $2.50 + 30,000 at $10.
    assert.equal(worstCaseCost({ model: SONNET, caps: LOOP_CAPS }, PRICES).dollars, 0.55);
    // Forced tool_choice: 20,000 at $2.50 + 1,024 at $10.
    assert.equal(worstCaseCost({ model: SONNET, caps: FORCED_CHOICE_CAPS }, PRICES).dollars.toFixed(5), "0.06024");
    // One refresh ping: 1,000 at $0.125 + 16 at $0.50. The refresh step sends two.
    assert.equal(worstCaseCost({ model: HAIKU, caps: REFRESH_PING_CAPS }, PRICES).dollars.toFixed(6), "0.000133");
    const plan = planCost(STEPS);
    assert.equal(plan.total.toFixed(4), "0.6380");
    assert.equal(plan.perModel[HAIKU].requests, 11);
    assert.equal(plan.perModel[SONNET].requests, 10);
  });

  test("refuses a per-request ceiling above Haiku's long-prompt price threshold", () => {
    assert.throws(() => worstCaseCost({ model: HAIKU, caps: { ...LOOP_CAPS, inputCeilingPerRequest: 150_000 } }, PRICES), /price threshold/);
  });
});

// ---------------------------------------------------------------------------
// Workload Identity Federation

/** A clock that the stub and the probe share; `sleep` moves it forward. */
function fakeClock(start = Date.parse("2026-12-16T10:00:00Z")) {
  let current = start;
  return {
    now: () => current,
    sleep: async (ms) => {
      current += ms;
    },
  };
}

/**
 * Fails when any credential the stub handed out appears in a recording or in
 * a printed line: the GitHub request token, every JWT (and its signature on
 * its own), and every access token. The four federation IDs are checked the
 * same way, because the recordings become a public artifact and a commit.
 */
async function assertNoTokens(stub, dir, lines) {
  const secrets = [
    stub.issued.requestToken,
    ...stub.issued.jwts,
    ...stub.issued.jwts.map((jwt) => jwt.split(".")[2]),
    ...stub.issued.accessTokens,
    STUB_RULE_ID,
    STUB_ORGANIZATION_ID,
    STUB_SERVICE_ACCOUNT_ID,
    STUB_WORKSPACE_ID,
  ];
  assert.ok(stub.issued.jwts.length > 0, "the stub issued no JWT, so the check would prove nothing");
  const files = await filesUnder(dir);
  assert.ok(files.length > 0, "no recording was written");
  for (const file of files) {
    const text = await readFile(file, "utf8");
    for (const secret of secrets) {
      assert.equal(text.includes(secret), false, `${file} holds a token or federation ID (${secret.slice(0, 12)}...)`);
    }
  }
  const stdout = lines.join("\n");
  for (const secret of secrets) {
    assert.equal(stdout.includes(secret), false, `stdout holds a token or federation ID (${secret.slice(0, 12)}...)`);
  }
}

async function runProbe(stub, args, { env = stub.env, clock = fakeClock() } = {}) {
  const dir = await tempDir();
  const lines = [];
  const code = await main([...args, "--base-url", stub.url, "--record-dir", dir], {
    env,
    log: (line) => lines.push(line),
    clientOptions: { now: clock.now, sleep: clock.sleep },
  });
  let summary = null;
  try {
    summary = JSON.parse(await readFile(path.join(dir, "summary.json"), "utf8"));
  } catch {
    // No summary: the probe stopped before sending anything.
  }
  return { code, dir, lines, summary };
}

const pathsOf = (stub) => stub.received.map((request) => request.path);
const fullScripts = () => ({
  [HAIKU]: [...fullLoopScript(HAIKU), message({ model: HAIKU, stopReason: "end_turn", content: [{ type: "text", text: "pong" }] })],
  [SONNET]: fullLoopScript(SONNET),
});

describe("WIF helpers", () => {
  test("decodeJwt returns the header and claims and drops the signature", () => {
    const header = { alg: "RS256", kid: "k1", typ: "JWT" };
    const claims = { sub: "repo:a/b:ref:refs/heads/main", aud: "https://api.anthropic.com" };
    const jwt = [header, claims].map((part) => Buffer.from(JSON.stringify(part)).toString("base64url")).join(".") + ".c2lnbmF0dXJl";
    const decoded = decodeJwt(jwt);
    assert.deepEqual(decoded, { header, claims });
    assert.equal(JSON.stringify(decoded).includes("c2lnbmF0dXJl"), false);
    assert.throws(() => decodeJwt("not-a-jwt"), /3 segments/);
  });

  test("ruleMatchFromClaims writes the hardened match block and warns on claims it cannot pin", () => {
    const claims = { ...claimsFor(), aud: "https://api.anthropic.com" };
    const { match, warnings } = ruleMatchFromClaims(claims);
    assert.deepEqual(match, {
      subject_prefix: "repo:schalkneethling@1001/dt-spike-1@2002:ref:refs/heads/main",
      audience: "https://api.anthropic.com",
      claims: {
        repository_id: "2002",
        repository_owner_id: "1001",
        workflow_ref: "schalkneethling/dt-spike-1/.github/workflows/anthropic-probe.yml@refs/heads/main",
        ref: "refs/heads/main",
        runner_environment: "github-hosted",
      },
      condition: 'claims.event_name in ["workflow_dispatch"]',
    });
    assert.deepEqual(warnings, []);
    const numeric = ruleMatchFromClaims({ ...claims, repository_id: 2002 });
    assert.equal(numeric.match.claims.repository_id, undefined);
    assert.match(numeric.warnings[0], /repository_id is a number/);
  });

  test("the recorder scrubs registered secrets and token-shaped strings", () => {
    const recorder = createRecorder({ dir: os.tmpdir() });
    recorder.addSecret("ghs_secret-request-token");
    recorder.addSecret("");
    const text = recorder.scrub("a ghs_secret-request-token b eyJhbGciOi.eyJzdWIiOi.c2ln c sk-ant-oat01-abc_DEF-1 d sk-ant-oat01- e");
    assert.equal(text, `a ${REDACTED} b ${REDACTED} c ${REDACTED} d sk-ant-oat01- e`);
  });

  test("the auth module refreshes with a fresh JWT before the access token expires", async () => {
    const clock = fakeClock();
    const stub = await startStub({ now: clock.now });
    const dir = await tempDir();
    try {
      const recorder = createRecorder({ dir });
      const auth = createWifAuth({ env: stub.env, baseUrl: stub.url, recorder, log: () => {}, maxExchanges: 3, now: clock.now });
      assert.equal((await auth.authenticate("initial")).ok, true);
      const first = await auth.headers();
      await clock.sleep(600_000 - REFRESH_MARGIN_MS);
      const second = await auth.headers();
      assert.notEqual(second.authorization, first.authorization);
      assert.deepEqual(auth.counts, { jwtFetches: 2, exchanges: 2 });
      const assertions = stub.received.filter((request) => request.path === "/v1/oauth/token").map((request) => request.body.assertion);
      assert.equal(new Set(assertions).size, 2, "each exchange used its own JWT");
    } finally {
      await stub.close();
      await rm(dir, { recursive: true, force: true });
    }
  });
});

describe("probe command", () => {
  test("a dry run against the real hosts sends nothing and prints the worst-case cost", async () => {
    const lines = [];
    let sent = 0;
    const code = await main([], {
      env: { ACTIONS_ID_TOKEN_REQUEST_URL: "https://example.invalid/idtoken?x=1", ACTIONS_ID_TOKEN_REQUEST_TOKEN: "unused" },
      log: (line) => lines.push(line),
      clientOptions: { fetchImpl: async () => { sent += 1; throw new Error("must not send"); } },
    });
    assert.equal(code, 0);
    assert.equal(sent, 0);
    assert.ok(lines.some((line) => line.startsWith("Worst-case cost for the whole run: $0.6380")));
    assert.ok(lines.some((line) => line.startsWith("Dry run")));
  });

  test("a live run outside a workflow sends nothing", async () => {
    const lines = [];
    const code = await main(["--live"], { env: {}, log: (line) => lines.push(line), clientOptions: { fetchImpl: async () => assert.fail("must not send") } });
    assert.equal(code, 2);
    assert.ok(lines.some((line) => line.includes("ACTIONS_ID_TOKEN_REQUEST_URL and ACTIONS_ID_TOKEN_REQUEST_TOKEN are not set")));
  });

  test("full mode: exchanges, runs every step, refreshes after expiry, and leaks no token", async () => {
    const clock = fakeClock();
    const stub = await startStub({ scripts: fullScripts(), forcedChoiceRejected: [SONNET], now: clock.now });
    try {
      const { code, dir, lines, summary } = await runProbe(stub, [], { clock });
      assert.equal(code, 0);

      // The GitHub JWT request: the documented URL shape and bearer.
      const [jwtRequest, exchangeRequest] = stub.received;
      assert.equal(jwtRequest.method, "GET");
      assert.equal(jwtRequest.url, `${GITHUB_TOKEN_PATH}?api-version=2.0&audience=https://api.anthropic.com`);
      assert.equal(jwtRequest.headers.authorization, `Bearer ${stub.issued.requestToken}`);

      // The exchange: exactly the documented fields, the JWT as the assertion.
      assert.equal(exchangeRequest.path, "/v1/oauth/token");
      assert.equal(exchangeRequest.headers["content-type"], "application/json");
      assert.equal(exchangeRequest.headers["anthropic-beta"], undefined);
      assert.deepEqual(exchangeRequest.body, {
        grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
        assertion: stub.issued.jwts[0],
        federation_rule_id: STUB_RULE_ID,
        organization_id: STUB_ORGANIZATION_ID,
        service_account_id: STUB_SERVICE_ACCOUNT_ID,
        workspace_id: STUB_WORKSPACE_ID,
      });

      // The recorded exchange keeps the shape, not the token.
      assert.equal(summary.exchange.status, 200);
      assert.deepEqual(summary.exchange.accessToken, { present: true, startsWithExpectedPrefix: true, length: stub.issued.accessTokens[0].length });
      assert.equal(summary.exchange.expiresIn, 600);
      assert.equal(summary.exchange.scope, "workspace:inference");
      assert.equal(summary.exchange.claims.workflow_ref, "schalkneethling/dt-spike-1/.github/workflows/anthropic-probe.yml@refs/heads/main");
      assert.equal(summary.exchange.ruleMatch.subject_prefix, claimsFor().sub);
      const recordedExchange = JSON.parse(await readFile(path.join(dir, "exchange", "01.json"), "utf8"));
      assert.deepEqual(recordedExchange.request.body, {
        grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
        assertion: "[REDACTED: GitHub JWT]",
        federation_rule_id: REDACTED,
        organization_id: REDACTED,
        service_account_id: REDACTED,
        workspace_id: REDACTED,
      });
      assert.equal(recordedExchange.response.body.access_token, "[REDACTED: access token]");
      assert.equal(recordedExchange.response.body.expires_in, 600);
      const recordedJwt = JSON.parse(await readFile(path.join(dir, "github-jwt", "01.json"), "utf8"));
      assert.equal(recordedJwt.response.body.value, "[REDACTED: GitHub JWT]");
      assert.equal(recordedJwt.meta.jwtClaims.repository_id, "2002");
      assert.deepEqual(recordedJwt.meta.jwtHeader, { alg: "RS256", kid: "stub-kid", typ: "JWT" });

      // The claims are printed before the exchange, so the owner can write the rule.
      const claimsLine = lines.findIndex((line) => line.includes('"workflow_ref"'));
      const exchangeLine = lines.findIndex((line) => line.startsWith("Exchange (initial): status 200"));
      assert.ok(claimsLine >= 0 && claimsLine < exchangeLine);

      // Every API request carries the bearer token and no key.
      const apiRequests = stub.received.filter((request) => request.path.startsWith("/v1/m"));
      for (const request of apiRequests) {
        assert.match(request.headers.authorization, /^Bearer sk-ant-oat01-stub/);
        assert.equal(request.headers["x-api-key"], undefined);
        assert.equal(request.headers["anthropic-beta"], undefined);
      }
      assert.equal(summary.steps["haiku-loop"].status, "end_turn");
      assert.equal(summary.steps["sonnet-loop"].status, "end_turn");
      assert.equal(summary.steps["sonnet-forced-tool-choice"].status, 400);
      assert.equal(summary.steps["sonnet-forced-tool-choice"].body.error.message, FORCED_CHOICE_MESSAGE);

      // The refresh: wait out the token, see it refused, fetch a fresh JWT, exchange, call again.
      const refresh = summary.steps.refresh;
      assert.equal(refresh.waitedMs, 600_000 + REFRESH_MARGIN_MS);
      assert.equal(refresh.expiredTokenCall.status, 401);
      assert.equal(refresh.exchange.status, 200);
      assert.equal(refresh.freshJwt, true);
      assert.equal(refresh.newTokenCall.status, 200);
      assert.equal(stub.issued.jwts.length, 2);
      assert.equal(stub.issued.accessTokens.length, 2);
      const expiredCall = stub.received.findLast((request) => request.headers.authorization === `Bearer ${stub.issued.accessTokens[0]}`);
      const renewedCall = stub.received.at(-1);
      assert.equal(expiredCall.body.max_tokens, REFRESH_PING_CAPS.maxTokensPerRequest);
      assert.equal(renewedCall.headers.authorization, `Bearer ${stub.issued.accessTokens[1]}`);
      assert.deepEqual(summary.authCounts, { jwtFetches: 2, exchanges: 2 });

      await assertNoTokens(stub, dir, lines);
      await rm(dir, { recursive: true, force: true });
    } finally {
      await stub.close();
    }
  });

  for (const [name, claims] of [
    ["a second workflow file in the same repository (different workflow_ref)", claimsFor({ workflow: "anthropic-probe-other.yml" })],
    ["the second repository (different repository_id)", claimsFor({ repo: "dt-spike-1-consumer", workflow: "anthropic-probe-foreign.yml" })],
  ]) {
    test(`refusal mode: a JWT from ${name} gets 401 and no Messages request is sent`, async () => {
      const stub = await startStub({ jwtClaims: claims });
      try {
        const { code, dir, lines, summary } = await runProbe(stub, ["--mode", "refusal"]);
        assert.equal(code, 0);
        assert.deepEqual(pathsOf(stub), [GITHUB_TOKEN_PATH, "/v1/oauth/token"]);
        assert.equal(summary.refusal.refused, true);
        assert.equal(summary.exchange.status, 401);
        assert.deepEqual(summary.exchange.error.error, { type: "authentication_error", message: AUTH_FAILED });
        assert.equal(summary.exchange.retryAfterPresent, false);
        assert.equal(summary.exchange.claims.workflow_ref, claims.workflow_ref);
        const recorded = JSON.parse(await readFile(path.join(dir, "exchange", "01.json"), "utf8"));
        assert.equal(recorded.response.status, 401);
        assert.ok(recorded.response.headers["request-id"]);
        await assertNoTokens(stub, dir, lines);
        await rm(dir, { recursive: true, force: true });
      } finally {
        await stub.close();
      }
    });
  }

  test("refusal mode fails loudly, and still records no token, when the rule accepts the JWT", async () => {
    const stub = await startStub();
    try {
      const { code, dir, lines, summary } = await runProbe(stub, ["--mode", "refusal"]);
      assert.equal(code, 1);
      assert.equal(summary.exchange.status, 200);
      assert.equal(summary.refusal.refused, false);
      assert.ok(lines.some((line) => line.startsWith("SECURITY FINDING")));
      assert.deepEqual(pathsOf(stub), [GITHUB_TOKEN_PATH, "/v1/oauth/token"]);
      assert.equal(stub.issued.accessTokens.length, 1);
      await assertNoTokens(stub, dir, lines);
      await rm(dir, { recursive: true, force: true });
    } finally {
      await stub.close();
    }
  });

  test("full mode stops before any Messages request when the exchange is refused", async () => {
    const stub = await startStub({ jwtClaims: claimsFor({ workflow: "anthropic-probe-other.yml" }), scripts: fullScripts() });
    try {
      const { code, dir, lines, summary } = await runProbe(stub, []);
      assert.equal(code, 1);
      assert.match(summary.stoppedEarly, /no Messages request was sent/);
      assert.deepEqual(pathsOf(stub), [GITHUB_TOKEN_PATH, "/v1/oauth/token"]);
      await assertNoTokens(stub, dir, lines);
      await rm(dir, { recursive: true, force: true });
    } finally {
      await stub.close();
    }
  });

  test("before the rule exists: the claims are printed and the exchange fails on the placeholder rule ID", async () => {
    const stub = await startStub();
    try {
      const env = { ...stub.env, ANTHROPIC_FEDERATION_RULE_ID: "none" };
      const { code, dir, lines, summary } = await runProbe(stub, [], { env });
      assert.equal(code, 1);
      assert.equal(summary.exchange.status, 400);
      assert.equal(summary.exchange.error.error.type, "invalid_request_error");
      assert.ok(lines.some((line) => line.includes('"repository_id": "2002"')));
      assert.ok(lines.some((line) => line.includes('"subject_prefix": "repo:schalkneethling@1001/dt-spike-1@2002:ref:refs/heads/main"')));
      await assertNoTokens(stub, dir, lines);
      await rm(dir, { recursive: true, force: true });
    } finally {
      await stub.close();
    }
  });

  test("a missing federation variable skips the exchange after printing the claims", async () => {
    const stub = await startStub();
    try {
      const { ANTHROPIC_ORGANIZATION_ID, ...env } = stub.env;
      const { code, dir, lines, summary } = await runProbe(stub, [], { env });
      assert.equal(code, 1);
      assert.equal(summary.exchange.stage, "configuration");
      assert.deepEqual(pathsOf(stub), [GITHUB_TOKEN_PATH]);
      assert.ok(lines.some((line) => line === "Exchange skipped: ANTHROPIC_ORGANIZATION_ID not set."));
      await assertNoTokens(stub, dir, lines);
      await rm(dir, { recursive: true, force: true });
    } finally {
      await stub.close();
    }
  });

  test("--sdk-beta-headers adds the SDK's anthropic-beta values to the exchange and to API requests", async () => {
    const stub = await startStub();
    try {
      const { code, dir } = await runProbe(stub, ["--only", "models", "--sdk-beta-headers"]);
      assert.equal(code, 0);
      const exchange = stub.received.find((request) => request.path === "/v1/oauth/token");
      assert.equal(exchange.headers["anthropic-beta"], SDK_BETA.exchange);
      const lookups = stub.received.filter((request) => request.path.startsWith("/v1/models/"));
      assert.equal(lookups.length, 2);
      for (const lookup of lookups) assert.equal(lookup.headers["anthropic-beta"], SDK_BETA.api);
      await rm(dir, { recursive: true, force: true });
    } finally {
      await stub.close();
    }
  });

  test("records a refused model lookup and still runs the Messages steps", async () => {
    const stub = await startStub({ refuseModels: true, scripts: fullScripts(), forcedChoiceRejected: [SONNET] });
    try {
      const { code, dir, summary } = await runProbe(stub, ["--only", "models,haiku-loop"]);
      assert.equal(code, 0);
      assert.equal(summary.stoppedEarly, undefined);
      assert.equal(summary.steps.models.refused, `${HAIKU} 403, ${SONNET} 403`);
      assert.equal(summary.steps.models[HAIKU].error.type, "permission_error");
      assert.equal(summary.steps["haiku-loop"].status, "end_turn");
      await rm(dir, { recursive: true, force: true });
    } finally {
      await stub.close();
    }
  });

  test("a response body that breaks mid-read is recorded, not a crash", async () => {
    const stub = await startStub();
    const dir = await tempDir();
    try {
      const broken = () =>
        new Response(new ReadableStream({ start: (controller) => controller.error(new Error("connection reset")) }), { status: 200 });
      // GitHub's endpoint answers normally; the exchange's body breaks.
      const fetchImpl = async (url, init) => (String(url).endsWith("/v1/oauth/token") ? broken() : fetch(url, init));
      const recorder = createRecorder({ dir });
      const auth = createWifAuth({ env: stub.env, baseUrl: stub.url, recorder, log: () => {}, maxExchanges: 1, fetchImpl });
      const result = await auth.authenticate("initial");
      assert.equal(result.ok, false);
      assert.equal(result.status, 200);
      assert.match(result.networkError, /connection reset/);
      const recorded = JSON.parse(await readFile(path.join(dir, "exchange", "01.json"), "utf8"));
      assert.equal(recorded.response.status, 200);
      assert.match(recorded.response.networkError, /connection reset/);
      assert.equal(recorded.request.body.organization_id, REDACTED);

      // The same for GitHub's endpoint.
      const brokenJwt = createWifAuth({ env: stub.env, baseUrl: stub.url, recorder, log: () => {}, maxExchanges: 1, fetchImpl: async () => broken() });
      const jwtResult = await brokenJwt.authenticate("initial");
      assert.equal(jwtResult.stage, "github-jwt");
      assert.match(jwtResult.error, /connection reset/);
      assert.ok(recorder.written.some((file) => file.includes(`${path.sep}github-jwt${path.sep}`)));
    } finally {
      await stub.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  test("each workflow's timeout-minutes is above the probe's worst-case duration", async () => {
    const here = path.dirname(fileURLToPath(import.meta.url));
    const fullMinutes = Math.ceil(worstCaseDurationMs(STEPS, "full") / 60_000);
    const refusalMinutes = Math.ceil(worstCaseDurationMs([], "refusal") / 60_000);
    assert.equal(fullMinutes, 79);
    for (const [file, minutes] of [
      ["scratch-workflows/anthropic-probe.yml", fullMinutes],
      ["scratch-workflows/anthropic-probe-other.yml", refusalMinutes],
      ["consumer-workflows/anthropic-probe-foreign.yml", refusalMinutes],
    ]) {
      const text = await readFile(path.join(here, file), "utf8");
      const timeout = Number(/^\s+timeout-minutes: (\d+)$/m.exec(text)?.[1]);
      // Five minutes or more for checkout, setup and upload.
      assert.ok(timeout >= minutes + 5, `${file}: timeout-minutes ${timeout} is not above ${minutes} + 5`);
    }
  });
});
