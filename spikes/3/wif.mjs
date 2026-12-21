// Workload Identity Federation (WIF) for the probe, in plain `fetch`.
//
// The flow, step by step (sources in config.mjs):
//   1. GET "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=https://api.anthropic.com"
//      with `Authorization: Bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN`. The JSON
//      response's `value` is a GitHub-signed JWT, valid for about 5 minutes.
//   2. Print the JWT's decoded header and claims, signature dropped, so the
//      owner can write or check the federation rule.
//   3. POST the JWT to /v1/oauth/token with the four federation IDs. A match
//      returns `access_token` (`sk-ant-oat01-...`) and `expires_in`; a refusal
//      returns 401 `authentication_error`, "Authentication failed".
//   4. Send `authorization: Bearer <access_token>` on API requests. Shortly
//      before `expires_in` runs out, repeat steps 1 to 3: the request URL
//      stays valid for the whole job, and each exchange needs a fresh JWT.
//
// Neither token is written anywhere: both live only in this closure, every
// token is registered with the recorder's scrubber the moment it arrives, and
// recorded bodies replace the token fields before the scrubber runs.

import {
  ACCESS_TOKEN_PREFIX,
  FEDERATION_ENV,
  GITHUB_TOKEN_ENV,
  GRANT_TYPE_JWT_BEARER,
  REFRESH_MARGIN_MS,
  REQUIRED_FEDERATION_FIELDS,
  SDK_BETA,
  TOKEN_PATH,
  WIF_AUDIENCE,
} from "./config.mjs";
import { REDACTED, redactHeaders } from "./recorder.mjs";

// Each GitHub JWT request and each exchange gives up after this long.
export const WIF_REQUEST_TIMEOUT_MS = 30_000;
const JWT_PLACEHOLDER = "[REDACTED: GitHub JWT]";
const ACCESS_TOKEN_PLACEHOLDER = "[REDACTED: access token]";

// The claims the hardened federation rule pins with exact string values
// (the sixth ADR decision in issue #4, and the README template in issue #11).
const RULE_CLAIMS = ["repository_id", "repository_owner_id", "workflow_ref", "ref", "runner_environment"];
// The spike's rule narrows the event list to manual dispatches.
const RULE_EVENTS = ["workflow_dispatch"];

/** @param {string} segment */
function decodeSegment(segment) {
  return JSON.parse(Buffer.from(segment, "base64url").toString("utf8"));
}

/**
 * Decodes a JWT's header and claims. The signature segment is dropped and
 * never returned, so the result is safe to print and record.
 * @param {string} jwt
 * @returns {{ header: Record<string, unknown>, claims: Record<string, unknown> }}
 */
export function decodeJwt(jwt) {
  const parts = jwt.split(".");
  if (parts.length !== 3) {
    throw new Error(`expected a JWT with 3 segments, got ${parts.length}`);
  }
  return { header: decodeSegment(parts[0]), claims: decodeSegment(parts[1]) };
}

/**
 * The federation rule's `match` block for a run with these claims, following
 * the hardened template with the event list narrowed to `workflow_dispatch`.
 * Matcher semantics come from the WIF reference, "Rule matching semantics":
 * `subject_prefix` without a trailing `*` is an exact match, and `claims`
 * values must be strings.
 * @param {Record<string, unknown>} claims
 */
export function ruleMatchFromClaims(claims) {
  /** @type {string[]} */
  const warnings = [];
  /** @type {Record<string, string>} */
  const pinned = {};
  for (const name of RULE_CLAIMS) {
    const value = claims[name];
    if (typeof value === "string") {
      pinned[name] = value;
    } else {
      warnings.push(
        `claim ${name} is ${value === undefined ? "absent" : `a ${typeof value}`}, so the rule's claims map cannot pin it; use the condition instead`,
      );
    }
  }
  const audience = claims.aud;
  const audiences = Array.isArray(audience) ? audience : [audience];
  if (!audiences.includes(WIF_AUDIENCE)) {
    warnings.push(`aud is ${JSON.stringify(audience)}, not ${WIF_AUDIENCE}`);
  }
  return {
    match: {
      subject_prefix: typeof claims.sub === "string" ? claims.sub : null,
      audience: WIF_AUDIENCE,
      claims: pinned,
      condition: `claims.event_name in ${JSON.stringify(RULE_EVENTS)}`,
    },
    warnings,
  };
}

/**
 * Reads the four federation IDs from the environment.
 * @param {NodeJS.ProcessEnv} env
 */
export function readFederationIds(env) {
  /** @type {Record<string, string>} */
  const ids = {};
  for (const [field, name] of Object.entries(FEDERATION_ENV)) {
    const value = env[name]?.trim();
    if (value) ids[field] = value;
  }
  const missing = REQUIRED_FEDERATION_FIELDS.filter((field) => !ids[field]).map(
    (field) => FEDERATION_ENV[/** @type {keyof typeof FEDERATION_ENV} */ (field)],
  );
  return { ids, missing };
}

// Tagged IDs (`fdrl_`, `svac_`, `wrkspc_`) and the organization UUID, as the
// WIF reference's "Token exchange request" table describes them.
const FEDERATION_ID_SHAPE = /^(?:(?:fdrl|svac|wrkspc)_[A-Za-z0-9]+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/i;

/**
 * The exchange body as recorded: the JWT and the four federation IDs are
 * replaced; which fields were sent stays visible.
 * @param {Record<string, string>} body
 */
export function redactExchangeBody(body) {
  const recorded = { ...body, assertion: JWT_PLACEHOLDER };
  for (const field of Object.keys(FEDERATION_ENV)) {
    if (field in recorded) recorded[field] = REDACTED;
  }
  return recorded;
}

async function readJson(res) {
  const text = await res.text();
  try {
    return JSON.parse(text);
  } catch {
    return { unparsedText: text };
  }
}

/**
 * @param {{
 *   env: NodeJS.ProcessEnv,
 *   baseUrl: string,
 *   recorder: ReturnType<typeof import("./recorder.mjs").createRecorder>,
 *   log: (line: string) => void,
 *   maxExchanges: number,
 *   sdkBetaHeaders?: boolean,
 *   fetchImpl?: typeof fetch,
 *   now?: () => number,
 * }} options
 */
export function createWifAuth({ env, baseUrl, recorder, log, maxExchanges, sdkBetaHeaders = false, fetchImpl = fetch, now = Date.now }) {
  const requestUrl = env[GITHUB_TOKEN_ENV.url] ?? "";
  const requestToken = env[GITHUB_TOKEN_ENV.token] ?? "";
  recorder.addSecret(requestToken);
  const { ids } = readFederationIds(env);
  // The four IDs are not secret, but the recordings become a public artifact
  // and a commit, so they are kept out the same way the credential headers
  // are. Only ID-shaped values are registered, so a placeholder such as
  // "none" does not erase that word from every recording.
  for (const value of Object.values(ids)) {
    if (FEDERATION_ID_SHAPE.test(value)) recorder.addSecret(value);
  }

  /** @type {string | null} */
  let accessToken = null;
  let expiresAt = 0;
  let exchanges = 0;
  let jwtFetches = 0;

  /**
   * Step 1 and 2: fetches a GitHub JWT, registers it as a secret, prints and
   * records its claims without the signature.
   * @param {string} purpose  for example `initial` or `refresh`
   */
  async function fetchGitHubJwt(purpose) {
    jwtFetches += 1;
    const url = `${requestUrl}&audience=${WIF_AUDIENCE}`;
    const headers = { authorization: `Bearer ${requestToken}` };
    const recordedRequest = {
      method: "GET",
      // The URL is recorded by name: its query string is the runner's, and
      // nothing the probe needs to keep.
      url: `$${GITHUB_TOKEN_ENV.url}&audience=${WIF_AUDIENCE}`,
      host: URL.canParse(requestUrl) ? new URL(requestUrl).host : null,
      headers: redactHeaders(headers),
    };
    let res;
    let body;
    // Reading the body sits inside the try too, so a connection that breaks
    // mid-body is recorded like any other network failure.
    try {
      res = await fetchImpl(url, { headers, signal: AbortSignal.timeout(WIF_REQUEST_TIMEOUT_MS) });
      body = await readJson(res);
    } catch (error) {
      const networkError = error instanceof Error ? `${error.name}: ${error.message}` : String(error);
      await recorder.record("github-jwt", { request: recordedRequest, response: { status: res?.status ?? null, networkError }, meta: { purpose } });
      return { ok: false, error: `GitHub token request failed: ${networkError}` };
    }
    const jwt = typeof body?.value === "string" ? body.value : null;
    recorder.addSecret(jwt);
    let decoded = null;
    let decodeError = null;
    if (jwt) {
      try {
        decoded = decodeJwt(jwt);
      } catch (error) {
        decodeError = error instanceof Error ? error.message : String(error);
      }
    }
    await recorder.record("github-jwt", {
      request: recordedRequest,
      response: {
        status: res.status,
        headers: redactHeaders(Object.fromEntries(res.headers)),
        body: jwt ? { ...body, value: JWT_PLACEHOLDER } : body,
      },
      meta: { purpose, jwtHeader: decoded?.header ?? null, jwtClaims: decoded?.claims ?? null, decodeError },
    });
    if (res.status !== 200 || !jwt || !decoded) {
      return { ok: false, error: `GitHub token request returned ${res.status}${decodeError ? ` (${decodeError})` : ""}` };
    }

    const rule = ruleMatchFromClaims(decoded.claims);
    log(`GitHub JWT (${purpose}) header, signature dropped: ${JSON.stringify(decoded.header)}`);
    log(`GitHub JWT (${purpose}) claims, signature dropped:`);
    log(JSON.stringify(decoded.claims, null, 2));
    log(`Federation rule "match" for a run with these claims (hardened template, events narrowed to workflow_dispatch):`);
    log(JSON.stringify(rule.match, null, 2));
    for (const warning of rule.warnings) log(`Warning: ${warning}`);
    return { ok: true, jwt, header: decoded.header, claims: decoded.claims, rule };
  }

  /**
   * Step 3: exchanges one JWT. Never retried: a retry needs a fresh JWT,
   * because Anthropic accepts each `jti` once.
   * @param {string} jwt
   * @param {string} purpose
   */
  async function exchange(jwt, purpose) {
    if (exchanges >= maxExchanges) {
      return { ok: false, status: null, blocked: `exchange cap of ${maxExchanges} reached` };
    }
    exchanges += 1;
    const body = { grant_type: GRANT_TYPE_JWT_BEARER, assertion: jwt, ...ids };
    /** @type {Record<string, string>} */
    const headers = { "content-type": "application/json" };
    if (sdkBetaHeaders) headers["anthropic-beta"] = SDK_BETA.exchange;
    const url = new URL(TOKEN_PATH, baseUrl).toString();
    const recordedRequest = { method: "POST", url, headers: redactHeaders(headers), body: redactExchangeBody(body) };

    let res;
    let response;
    try {
      res = await fetchImpl(url, {
        method: "POST",
        headers,
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(WIF_REQUEST_TIMEOUT_MS),
      });
      response = await readJson(res);
    } catch (error) {
      const networkError = error instanceof Error ? `${error.name}: ${error.message}` : String(error);
      await recorder.record("exchange", { request: recordedRequest, response: { status: res?.status ?? null, networkError }, meta: { purpose } });
      return { ok: false, status: res?.status ?? null, networkError };
    }
    const token = typeof response?.access_token === "string" ? response.access_token : null;
    recorder.addSecret(token);
    const retryAfter = res.headers.get("retry-after");
    const summary = {
      ok: res.status === 200 && token !== null,
      status: res.status,
      purpose,
      accessToken: token
        ? { present: true, startsWithExpectedPrefix: token.startsWith(ACCESS_TOKEN_PREFIX), length: token.length }
        : { present: false },
      expiresIn: response?.expires_in ?? null,
      tokenType: response?.token_type ?? null,
      scope: response?.scope ?? null,
      error: res.status === 200 ? null : response,
      retryAfterPresent: retryAfter !== null,
      retryAfter,
      requestId: res.headers.get("request-id"),
    };
    await recorder.record("exchange", {
      request: recordedRequest,
      response: {
        status: res.status,
        headers: redactHeaders(Object.fromEntries(res.headers)),
        body: token ? { ...response, access_token: ACCESS_TOKEN_PLACEHOLDER } : response,
      },
      meta: { purpose, accessToken: summary.accessToken, retryAfterPresent: summary.retryAfterPresent },
    });
    if (summary.ok && typeof summary.expiresIn === "number") {
      accessToken = token;
      expiresAt = now() + summary.expiresIn * 1000;
    }
    log(
      `Exchange (${purpose}): status ${res.status}` +
        (summary.ok
          ? `, access_token starts with ${ACCESS_TOKEN_PREFIX}: ${summary.accessToken.startsWithExpectedPrefix ? "yes" : "no"} (value withheld), expires_in ${summary.expiresIn}, scope ${summary.scope}`
          : `, body ${JSON.stringify(response)}, retry-after ${retryAfter === null ? "absent" : `present (${retryAfter})`}`),
    );
    return summary;
  }

  /**
   * Steps 1 to 3 together.
   * @param {string} purpose
   */
  async function authenticate(purpose) {
    const fetched = await fetchGitHubJwt(purpose);
    if (!fetched.ok) {
      return { ok: false, stage: "github-jwt", error: fetched.error };
    }
    const { missing } = readFederationIds(env);
    if (missing.length) {
      log(`Exchange skipped: ${missing.join(", ")} not set.`);
      return { ok: false, stage: "configuration", claims: fetched.claims, ruleMatch: fetched.rule.match, error: `${missing.join(", ")} not set` };
    }
    const result = await exchange(fetched.jwt, purpose);
    return { ...result, stage: "exchange", claims: fetched.claims, ruleMatch: fetched.rule.match, ruleWarnings: fetched.rule.warnings };
  }

  /** Headers for the token held now, without any refresh. */
  function currentHeaders() {
    if (!accessToken) {
      throw new Error("no access token: the exchange has not succeeded");
    }
    /** @type {Record<string, string>} */
    const headers = { authorization: `Bearer ${accessToken}` };
    if (sdkBetaHeaders) headers["anthropic-beta"] = SDK_BETA.api;
    return headers;
  }

  return {
    authenticate,
    currentHeaders,
    /**
     * Step 4: headers for an API request, refreshing first when the token
     * expires within the margin.
     */
    async headers() {
      if (accessToken && now() >= expiresAt - REFRESH_MARGIN_MS) {
        log("Access token expires within the refresh margin; refreshing.");
        const refreshed = await authenticate("proactive-refresh");
        if (!refreshed.ok) {
          throw new Error(`refresh failed: ${refreshed.error ? JSON.stringify(refreshed.error) : `status ${refreshed.status}`}`);
        }
      }
      return currentHeaders();
    },
    get expiresAt() {
      return expiresAt;
    },
    get counts() {
      return { jwtFetches, exchanges };
    },
  };
}
