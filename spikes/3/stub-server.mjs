// A local stand-in for three services, so the probe's logic is proven before
// anyone spends money or needs a workflow:
//
// - GitHub's OIDC token endpoint (ACTIONS_ID_TOKEN_REQUEST_URL): answers
//   `GET <url>&audience=...` with `{ "value": <JWT> }` when the bearer is the
//   request token (GitHub OIDC reference, "Methods for requesting the OIDC
//   token"). Each JWT is new, with its own `jti`, `iat` and `exp`. The
//   signature is fake: the stub checks claims, not signatures.
// - Anthropic's token exchange, POST /v1/oauth/token: checks the request
//   fields, the JWT's `exp` and `jti`, and the rule's matchers, then returns
//   `access_token`, `token_type`, `expires_in`, `scope`, or the opaque 401
//   `authentication_error` "Authentication failed" (WIF reference, "Token
//   exchange request", "Token exchange response", "Errors"). The access
//   token's lifetime is the lesser of the rule's lifetime and twice the JWT's
//   remaining lifetime (WIF overview, "Token lifetime and refresh").
// - The Messages and Models APIs, which now require a live
//   `authorization: Bearer` token and answer 401 for an expired one. Shapes:
//   - message: prompt-caching doc's pre-warm example (id, type, role, content,
//     model, stop_reason, stop_sequence, usage with cache fields);
//   - refusal: `stop_details` with `type`, `category`, `explanation` (claude-api
//     skill, python/claude-api/README.md "Structured Stop Details");
//   - errors: `{ type: "error", error: { type, message }, request_id }`
//     (skill, shared/error-codes.md);
//   - the forced `tool_choice` 400 message, quoted from the same file;
//   - model lookup: `max_input_tokens`, `max_tokens` (skill, shared/models.md).
// Response bodies here are illustrative; only a live run shows the real ones.

import { randomBytes } from "node:crypto";
import { createServer } from "node:http";

let counter = 0;
const nextId = (prefix) => `${prefix}_stub${String(++counter).padStart(4, "0")}`;
const randomPart = () => randomBytes(18).toString("base64url");

export const GITHUB_TOKEN_PATH = "/_apis/stub-idtoken";
export const STUB_RULE_ID = "fdrl_stubrule01";
export const STUB_ORGANIZATION_ID = "00000000-0000-4000-8000-000000000001";
export const STUB_SERVICE_ACCOUNT_ID = "svac_stubaccount01";
export const STUB_WORKSPACE_ID = "wrkspc_stubworkspace01";
export const AUTH_FAILED = "Authentication failed";

// Claims shaped like the GitHub OIDC reference's claim table, for a
// `workflow_dispatch` run of the trusted workflow on `main` in a repository
// created after July 15, 2026 (immutable `sub`). The IDs are made up.
const OWNER = "schalkneethling";
const OWNER_ID = "1001";
const REPOS = {
  "dt-spike-1": "2002",
  "dt-spike-1-consumer": "3003",
};

/**
 * @param {{ repo?: keyof typeof REPOS, workflow?: string }} [options]
 */
export function claimsFor({ repo = "dt-spike-1", workflow = "anthropic-probe.yml" } = {}) {
  const repoId = REPOS[repo];
  return {
    iss: "https://token.actions.githubusercontent.com",
    sub: `repo:${OWNER}@${OWNER_ID}/${repo}@${repoId}:ref:refs/heads/main`,
    repository: `${OWNER}/${repo}`,
    repository_id: repoId,
    repository_owner: OWNER,
    repository_owner_id: OWNER_ID,
    repository_visibility: "public",
    ref: "refs/heads/main",
    ref_type: "branch",
    event_name: "workflow_dispatch",
    workflow: "Anthropic probe",
    workflow_ref: `${OWNER}/${repo}/.github/workflows/${workflow}@refs/heads/main`,
    runner_environment: "github-hosted",
    actor: OWNER,
  };
}

/** The spike's hardened rule, written out from the trusted claims. */
export function trustedRule() {
  const claims = claimsFor();
  return {
    id: STUB_RULE_ID,
    organizationId: STUB_ORGANIZATION_ID,
    serviceAccountId: STUB_SERVICE_ACCOUNT_ID,
    workspaceId: STUB_WORKSPACE_ID,
    subjectPrefix: claims.sub,
    audience: "https://api.anthropic.com",
    claims: {
      repository_id: claims.repository_id,
      repository_owner_id: claims.repository_owner_id,
      workflow_ref: claims.workflow_ref,
      ref: claims.ref,
      runner_environment: claims.runner_environment,
    },
    // Stands in for the CEL condition `claims.event_name in ["workflow_dispatch"]`.
    events: ["workflow_dispatch"],
    tokenLifetimeSeconds: 900,
    scope: "workspace:inference",
  };
}

export function usage({ input = 50, output = 40, creation = 0, read = 0 } = {}) {
  return {
    input_tokens: input,
    cache_creation_input_tokens: creation,
    cache_read_input_tokens: read,
    output_tokens: output,
  };
}

export function message({ model, content, stopReason, usage: tokens = usage(), stopDetails = null }) {
  return {
    status: 200,
    body: {
      id: nextId("msg"),
      type: "message",
      role: "assistant",
      model,
      content,
      stop_reason: stopReason,
      stop_sequence: null,
      stop_details: stopDetails,
      usage: tokens,
    },
  };
}

export function errorResponse(status, type, text, headers = {}) {
  return { status, headers, body: { type: "error", error: { type, message: text }, request_id: nextId("req") } };
}

export const FORCED_CHOICE_MESSAGE = 'tool_choice: type "tool" and "any" are not supported for this model.';

const encode = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");

function decodeClaims(jwt) {
  const parts = typeof jwt === "string" ? jwt.split(".") : [];
  if (parts.length !== 3) return null;
  try {
    return JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
  } catch {
    return null;
  }
}

/** Every populated matcher must pass (WIF reference, "Rule matching semantics"). */
function ruleAccepts(rule, claims) {
  const prefix = rule.subjectPrefix;
  const subjectOk = prefix.endsWith("*") ? String(claims.sub).startsWith(prefix.slice(0, -1)) : claims.sub === prefix;
  const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  const claimsOk = Object.entries(rule.claims).every(([name, value]) => claims[name] === value);
  return subjectOk && audiences.includes(rule.audience) && claimsOk && rule.events.includes(claims.event_name);
}

/**
 * @param {{
 *   scripts?: Record<string, Array<object | ((request: object) => object)>>,
 *   forcedChoiceRejected?: string[],
 *   jwtClaims?: Record<string, unknown>,
 *   rule?: ReturnType<typeof trustedRule>,
 *   jwtLifetimeSeconds?: number,
 *   extraTokens?: string[],
 *   refuseModels?: boolean,
 *   now?: () => number,
 * }} options
 *   `scripts` maps a model ID to the responses its Messages requests get, in
 *   order. `jwtClaims` are the claims of every JWT the stub issues.
 *   `extraTokens` are bearer tokens accepted without an exchange, for tests
 *   that drive the client directly. `refuseModels` answers model lookups with
 *   a 403. `now` is the stub's clock in milliseconds.
 */
export async function startStub({
  scripts = {},
  forcedChoiceRejected = [],
  jwtClaims = claimsFor(),
  rule = trustedRule(),
  jwtLifetimeSeconds = 300,
  extraTokens = [],
  refuseModels = false,
  now = Date.now,
} = {}) {
  const queues = Object.fromEntries(Object.entries(scripts).map(([model, list]) => [model, [...list]]));
  const received = [];
  const requestToken = `ghs_stubrequest${randomPart()}`;
  // Every credential the stub hands out, so a test can search for each one.
  const issued = { requestToken, jwts: [], accessTokens: [] };
  const usedJti = new Set();
  /** @type {Map<string, number>} access token to expiry in ms */
  const live = new Map(extraTokens.map((token) => [token, Infinity]));

  const server = createServer(async (req, res) => {
    let raw = "";
    for await (const chunk of req) raw += chunk;
    let body = null;
    try {
      body = raw ? JSON.parse(raw) : null;
    } catch {
      body = { unparsedText: raw };
    }
    const url = new URL(req.url, "http://stub");
    const entry = { method: req.method, url: req.url, path: url.pathname, headers: req.headers, body };
    received.push(entry);

    const reply = ({ status, headers = {}, body: payload }) => {
      res.writeHead(status, { "content-type": "application/json", "request-id": nextId("req"), ...headers });
      res.end(JSON.stringify(payload));
    };

    // GitHub's token endpoint.
    if (req.method === "GET" && url.pathname === GITHUB_TOKEN_PATH) {
      if (req.headers.authorization !== `Bearer ${requestToken}`) {
        return reply({ status: 401, body: { message: "Bad request token" } });
      }
      const iat = Math.floor(now() / 1000);
      const claims = {
        jti: nextId("jti"),
        ...jwtClaims,
        aud: url.searchParams.get("audience"),
        nbf: iat,
        iat,
        exp: iat + jwtLifetimeSeconds,
      };
      const jwt = `${encode({ alg: "RS256", kid: "stub-kid", typ: "JWT" })}.${encode(claims)}.${randomPart()}${randomPart()}`;
      issued.jwts.push(jwt);
      return reply({ status: 200, body: { count: 1, value: jwt } });
    }

    // Anthropic's token exchange.
    if (req.method === "POST" && url.pathname === "/v1/oauth/token") {
      const missing = ["grant_type", "assertion", "federation_rule_id", "organization_id"].filter((field) => !body?.[field]);
      if (missing.length || body.grant_type !== "urn:ietf:params:oauth:grant-type:jwt-bearer") {
        return reply(errorResponse(400, "invalid_request_error", `missing or invalid field(s): ${missing.join(", ") || "grant_type"}`));
      }
      if (!String(body.federation_rule_id).startsWith("fdrl_")) {
        return reply(errorResponse(400, "invalid_request_error", "federation_rule_id: expected a fdrl_ tagged ID"));
      }
      const claims = decodeClaims(body.assertion);
      const nowSeconds = Math.floor(now() / 1000);
      const denied =
        !claims ||
        body.federation_rule_id !== rule.id ||
        body.organization_id !== rule.organizationId ||
        (body.service_account_id !== undefined && body.service_account_id !== rule.serviceAccountId) ||
        (body.workspace_id !== undefined && body.workspace_id !== rule.workspaceId) ||
        claims.exp + 30 < nowSeconds ||
        usedJti.has(claims.jti) ||
        !ruleAccepts(rule, claims);
      if (claims?.jti) usedJti.add(claims.jti);
      if (denied) {
        return reply(errorResponse(401, "authentication_error", AUTH_FAILED));
      }
      const lifetime = Math.max(60, Math.min(rule.tokenLifetimeSeconds, 2 * (claims.exp - nowSeconds)));
      const accessToken = `sk-ant-oat01-stub${randomPart()}`;
      issued.accessTokens.push(accessToken);
      live.set(accessToken, now() + lifetime * 1000);
      return reply({ status: 200, body: { access_token: accessToken, token_type: "Bearer", expires_in: lifetime, scope: rule.scope } });
    }

    // Every API route needs a live bearer token.
    const bearer = /^Bearer (.+)$/.exec(req.headers.authorization ?? "")?.[1];
    const expiry = bearer ? live.get(bearer) : undefined;
    if (req.headers["x-api-key"] !== undefined || expiry === undefined || expiry <= now()) {
      return reply(errorResponse(401, "authentication_error", "invalid bearer token"));
    }

    const modelMatch = req.method === "GET" && url.pathname.match(/^\/v1\/models\/([^/]+)$/);
    if (modelMatch && refuseModels) {
      return reply(errorResponse(403, "permission_error", "stub refuses model lookups"));
    }
    if (modelMatch) {
      return reply({
        status: 200,
        body: { type: "model", id: modelMatch[1], display_name: modelMatch[1], created_at: "2026-01-01T00:00:00Z", max_input_tokens: 1_000_000, max_tokens: 128_000 },
      });
    }
    if (req.method !== "POST" || url.pathname !== "/v1/messages") {
      return reply(errorResponse(404, "not_found_error", `no route ${req.method} ${url.pathname}`));
    }
    if (["any", "tool"].includes(body.tool_choice?.type) && forcedChoiceRejected.includes(body.model)) {
      return reply(errorResponse(400, "invalid_request_error", FORCED_CHOICE_MESSAGE));
    }
    const queue = queues[body.model];
    if (!queue || queue.length === 0) {
      return reply(errorResponse(500, "api_error", `stub has no scripted response left for ${body.model}`));
    }
    const next = queue.shift();
    return reply(typeof next === "function" ? next(entry) : next);
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = /** @type {import("node:net").AddressInfo} */ (server.address());
  const url = `http://127.0.0.1:${port}`;
  return {
    url,
    received,
    issued,
    /** The environment a workflow step would see, pointed at this stub. */
    env: {
      ACTIONS_ID_TOKEN_REQUEST_URL: `${url}${GITHUB_TOKEN_PATH}?api-version=2.0`,
      ACTIONS_ID_TOKEN_REQUEST_TOKEN: requestToken,
      ANTHROPIC_FEDERATION_RULE_ID: rule.id,
      ANTHROPIC_ORGANIZATION_ID: rule.organizationId,
      ANTHROPIC_SERVICE_ACCOUNT_ID: rule.serviceAccountId,
      ANTHROPIC_WORKSPACE_ID: rule.workspaceId,
    },
    remaining: (model) => queues[model]?.length ?? 0,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}
