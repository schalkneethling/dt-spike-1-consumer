// Writes every request and response pair to disk as JSON, with credentials
// removed, and scrubs the same credentials from everything the probe prints.
//
// Three layers keep a token out of a recording or a log line:
// 1. The callers build recorded bodies with the token fields already replaced
//    (wif.mjs), and `redactHeaders` replaces credential headers.
// 2. Every token the probe holds is registered with `addSecret` the moment it
//    arrives, and `scrub` replaces any remaining occurrence of it.
// 3. `scrub` also replaces anything shaped like a JWT, an `sk-ant-` token, or
//    a tagged federation ID, in case one reaches a body the probe did not
//    expect.

import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";

// Request headers that carry a credential. Response headers whose name holds
// "organization" are also replaced, because they identify the owner's account.
const SECRET_HEADERS = new Set(["x-api-key", "authorization", "cookie", "set-cookie"]);
export const REDACTED = "[REDACTED]";

// A JWT is three base64url segments; its header and payload are JSON objects,
// so both start with `eyJ` (base64url of `{"`). Anthropic tokens start with
// `sk-ant-` followed by a type such as `oat01` (access token) or `api03`.
const TOKEN_PATTERNS = [
  /eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*/g,
  /sk-ant-[A-Za-z0-9]+-[A-Za-z0-9_-]+/g,
  // Federation rule, service account and workspace IDs (WIF reference,
  // "Token exchange request"). Not secret, but kept out of public recordings.
  /\b(?:fdrl|svac|wrkspc)_[A-Za-z0-9]+/g,
];

/** @param {Record<string, string>} headers */
export function redactHeaders(headers) {
  /** @type {Record<string, string>} */
  const kept = {};
  for (const [name, value] of Object.entries(headers)) {
    const lower = name.toLowerCase();
    if (SECRET_HEADERS.has(lower) || lower.includes("organization")) {
      kept[lower] = REDACTED;
    } else {
      kept[lower] = value;
    }
  }
  return kept;
}

/**
 * @param {{ dir: string }} options
 */
export function createRecorder({ dir }) {
  const counters = new Map();
  const written = [];
  /** @type {Set<string>} */
  const secrets = new Set();
  let scrubbed = 0;

  /**
   * Replaces every registered secret and every token-shaped string.
   * @param {string} text
   */
  function scrub(text) {
    let result = text;
    for (const secret of secrets) {
      if (result.includes(secret)) {
        scrubbed += result.split(secret).length - 1;
        result = result.split(secret).join(REDACTED);
      }
    }
    for (const pattern of TOKEN_PATTERNS) {
      result = result.replace(pattern, () => {
        scrubbed += 1;
        return REDACTED;
      });
    }
    return result;
  }

  return {
    dir,
    written,
    get scrubbed() {
      return scrubbed;
    },
    scrub,
    /**
     * Registers a value that must never reach a file or stdout. Empty values
     * are ignored, so a missing variable cannot turn every "" into a match.
     * @param {string | null | undefined} value
     */
    addSecret(value) {
      if (typeof value === "string" && value.length > 0) {
        secrets.add(value);
      }
    },
    /**
     * @param {string} label  folder name, for example `loop-claude-haiku-5-5`
     * @param {{ request: object, response: object, meta?: object }} exchange
     */
    async record(label, exchange) {
      const sequence = (counters.get(label) ?? 0) + 1;
      counters.set(label, sequence);
      const text = scrub(
        JSON.stringify({ label, sequence, recordedAt: new Date().toISOString(), ...exchange }, null, 2),
      );
      const folder = path.join(dir, label);
      await mkdir(folder, { recursive: true });
      const file = path.join(folder, `${String(sequence).padStart(2, "0")}.json`);
      await writeFile(file, `${text}\n`);
      written.push(file);
      return file;
    },
    /**
     * Writes a file at the top of the recording folder, scrubbed the same way.
     * @param {string} name
     * @param {unknown} value
     */
    async writeJson(name, value) {
      await mkdir(dir, { recursive: true });
      const file = path.join(dir, name);
      await writeFile(file, `${scrub(JSON.stringify(value, null, 2))}\n`);
      written.push(file);
      return file;
    },
  };
}
