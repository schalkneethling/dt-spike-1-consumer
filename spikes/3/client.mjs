// A plain-`fetch` client for the Messages API with retries, a request budget,
// and recording. Header names and values come from the claude-api skill
// (curl/examples.md "Required Headers"; shared/models.md "Raw HTTP" for GET).
// Authentication is a bearer access token from Workload Identity Federation,
// sent as `authorization: Bearer <access_token>` in place of `x-api-key`
// ("Use WIF with GitHub Actions", the cURL example). The `auth` object
// (wif.mjs) supplies the header and refreshes the token when it is about to
// expire.

import {
  ANTHROPIC_VERSION,
  BACKOFF_BASE_MS,
  MAX_RETRY_WAIT_MS,
  RETRYABLE_STATUSES,
} from "./config.mjs";
import { redactHeaders } from "./recorder.mjs";

// Each Messages or Models attempt gives up after this long.
export const REQUEST_TIMEOUT_MS = 120_000;

/**
 * Reads `retry-after` as seconds or as an HTTP date.
 * @param {string | null} value
 * @param {number} nowMs
 * @returns {number | null} milliseconds to wait, or null when absent or unreadable
 */
export function parseRetryAfter(value, nowMs) {
  if (value === null || value.trim() === "") {
    return null;
  }
  const trimmed = value.trim();
  if (/^\d+(\.\d+)?$/.test(trimmed)) {
    return Math.round(Number(trimmed) * 1000);
  }
  const date = Date.parse(trimmed);
  if (Number.isNaN(date)) {
    return null;
  }
  return Math.max(0, date - nowMs);
}

/**
 * Exponential backoff with full jitter: a random wait between 0 and
 * base * 2^(retry - 1).
 * @param {number} retry  1 for the first retry
 * @param {() => number} random
 */
export function backoffMs(retry, random) {
  return Math.floor(random() * BACKOFF_BASE_MS * 2 ** (retry - 1));
}

/**
 * @param {{
 *   baseUrl: string,
 *   auth: { headers: () => Promise<Record<string, string>> },
 *   recorder: { record: (label: string, exchange: object) => Promise<string> },
 *   fetchImpl?: typeof fetch,
 *   sleep?: (ms: number) => Promise<void>,
 *   random?: () => number,
 *   now?: () => number,
 * }} options
 */
export function createClient({
  baseUrl,
  auth,
  recorder,
  fetchImpl = fetch,
  sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
  random = Math.random,
  now = Date.now,
}) {
  /**
   * Sends one logical request, retrying retryable statuses within the budget.
   * @param {{
   *   label: string,
   *   method?: "GET" | "POST",
   *   path: string,
   *   body?: object,
   *   budget: ReturnType<typeof import("./budget.mjs").createBudget>,
   *   authHeaders?: Record<string, string>,
   * }} request
   *   `authHeaders` replaces the auth object's headers for this request only;
   *   the refresh check uses it to send the expired token on purpose.
   */
  async function send({ label, method = "POST", path, body, budget, authHeaders }) {
    const url = new URL(path, baseUrl).toString();
    /** @type {Record<string, string>} */
    const headers = {
      "anthropic-version": ANTHROPIC_VERSION,
    };
    let json;
    if (method === "POST") {
      headers["content-type"] = "application/json";
      json = JSON.stringify(body);
      const bytes = Buffer.byteLength(json);
      if (bytes > budget.maxBodyBytes()) {
        return {
          ok: false,
          blocked: `request body is ${bytes} bytes, above the ${budget.maxBodyBytes()}-byte limit`,
          attempts: [],
        };
      }
    }

    const attempts = [];
    for (;;) {
      const check = budget.canSend();
      if (!check.ok) {
        return { ok: false, blocked: check.reason, attempts, last: attempts.at(-1) };
      }

      // Read per attempt, so a token refreshed during a retry wait is used.
      // A failed refresh stops the request before anything is sent.
      try {
        Object.assign(headers, authHeaders ?? (await auth.headers()));
      } catch (error) {
        const reason = error instanceof Error ? error.message : String(error);
        return { ok: false, blocked: `authentication failed before sending: ${reason}`, attempts, last: attempts.at(-1) };
      }
      const exchange = {
        request: { method, url, headers: redactHeaders(headers), body: body ?? null },
      };
      /** @type {{ status: number, headers: Record<string, string>, body: any, retryAfter: string | null } | null} */
      let response = null;
      let networkError = null;
      try {
        const res = await fetchImpl(url, {
          method,
          headers,
          body: json,
          signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
        });
        const text = await res.text();
        let parsed;
        try {
          parsed = JSON.parse(text);
        } catch {
          parsed = { unparsedText: text };
        }
        response = {
          status: res.status,
          headers: Object.fromEntries(res.headers),
          body: parsed,
          retryAfter: res.headers.get("retry-after"),
        };
      } catch (error) {
        networkError = error instanceof Error ? `${error.name}: ${error.message}` : String(error);
      }

      budget.settle(response?.status === 200 ? (response.body?.usage ?? null) : null);
      const recordedResponse = response
        ? { status: response.status, headers: redactHeaders(response.headers), body: response.body }
        : { networkError };
      await recorder.record(label, {
        ...exchange,
        response: recordedResponse,
        meta: {
          retryAfterPresent: response ? response.retryAfter !== null : false,
          budget: { ...budget.state, caps: undefined },
        },
      });
      const attempt = { status: response?.status ?? null, retryAfter: response?.retryAfter ?? null, networkError };
      attempts.push(attempt);

      const retryable = networkError !== null || RETRYABLE_STATUSES.has(response?.status ?? 0);
      const retriesUsed = attempts.length - 1;
      if (retryable && retriesUsed < budget.state.caps.maxRetries) {
        const fromHeader = parseRetryAfter(response?.retryAfter ?? null, now());
        const wait = Math.min(fromHeader ?? backoffMs(retriesUsed + 1, random), MAX_RETRY_WAIT_MS);
        attempt.waitedMs = wait;
        attempt.waitSource = fromHeader === null ? "backoff" : "retry-after";
        await sleep(wait);
        continue;
      }

      if (networkError !== null) {
        return { ok: false, networkError, attempts };
      }
      return {
        ok: response.status === 200,
        status: response.status,
        headers: response.headers,
        body: response.body,
        attempts,
      };
    }
  }

  return { send };
}
