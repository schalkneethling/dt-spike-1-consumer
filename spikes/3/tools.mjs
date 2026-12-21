// The three read-only tools from the plan (section 3.5), working against a
// fixture project. None can reach the network, spawn a process, or write.
//
// Tool definitions use the shape from the claude-api skill
// (shared/tool-use-concepts.md, "Tool Definition Structure") with
// `strict: true` (same file, "Strict tool use"), which requires
// `additionalProperties: false` and every property in `required`. Numeric
// limits are checked here, because structured outputs does not support
// `minimum` or `maximum` (same file, "JSON Schema Limitations").

import { lstat, readFile } from "node:fs/promises";
import path from "node:path";

export const MAX_LINES_PER_READ = 80;
export const MAX_MATCHES = 40;
export const MAX_SEARCHES = 3;

export const TOOL_DEFINITIONS = [
  {
    name: "read_file",
    description:
      "Read a range of lines from one file in the project. Call this to confirm how the updated package is used at a line that search_code found. Only paths in the file list from the user message are allowed, and at most 80 lines per call.",
    strict: true,
    input_schema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Project-relative path from the file list, for example src/app.js" },
        start_line: { type: "integer", description: "First line to read, counting from 1" },
        end_line: { type: "integer", description: "Last line to read, inclusive; at most start_line + 79" },
      },
      required: ["path", "start_line", "end_line"],
      additionalProperties: false,
    },
  },
  {
    name: "search_code",
    description:
      "Search the listed project files for a fixed string (no regular expressions). Call this to find where a symbol named in a release-note item is used. Returns at most 40 matches as path:line: text. At most three searches per package.",
    strict: true,
    input_schema: {
      type: "object",
      properties: {
        text: { type: "string", description: "The exact text to find" },
        paths: {
          type: "array",
          items: { type: "string" },
          description: "Paths from the file list to search; an empty array searches every listed file",
        },
        ignore_case: { type: "boolean", description: "Match without regard to letter case" },
      },
      required: ["text", "paths", "ignore_case"],
      additionalProperties: false,
    },
  },
  {
    name: "read_release_notes",
    description:
      "Return the release notes already fetched for a package version. Call this first to read the full text of the items you must assess.",
    strict: true,
    input_schema: {
      type: "object",
      properties: {
        package: { type: "string", description: "Package name, for example @scope/name" },
        version: { type: "string", description: "Version, for example 3.0.0" },
      },
      required: ["package", "version"],
      additionalProperties: false,
    },
  },
];

/**
 * @param {{ root: string, fileList: string[], releaseNotes: Record<string, string> }} options
 *   `releaseNotes` is keyed by `package@version`.
 */
export function createTools({ root, fileList, releaseNotes }) {
  const allowed = new Set(fileList);
  // Paths a tool has shown to the model in this loop. Findings may cite only these.
  const returnedPaths = new Set();
  let searches = 0;

  /** @param {string} candidate */
  async function checkPath(candidate) {
    if (typeof candidate !== "string" || candidate === "") {
      return "path must be a non-empty string";
    }
    if (path.isAbsolute(candidate) || candidate.split(/[\\/]/).includes("..")) {
      return `path ${candidate} must be relative and must not contain ..`;
    }
    if (!allowed.has(candidate)) {
      return `path ${candidate} is not in the file list`;
    }
    const stats = await lstat(path.join(root, candidate));
    if (stats.isSymbolicLink()) {
      return `path ${candidate} is a symbolic link`;
    }
    return null;
  }

  const handlers = {
    /** @param {{ path: string, start_line: number, end_line: number }} input */
    async read_file(input) {
      const problem = await checkPath(input.path);
      if (problem) {
        return { isError: true, text: problem };
      }
      const { start_line: start, end_line: end } = input;
      if (!Number.isInteger(start) || !Number.isInteger(end) || start < 1 || end < start) {
        return { isError: true, text: "start_line and end_line must be integers with 1 <= start_line <= end_line" };
      }
      if (end - start + 1 > MAX_LINES_PER_READ) {
        return { isError: true, text: `at most ${MAX_LINES_PER_READ} lines per call` };
      }
      const lines = (await readFile(path.join(root, input.path), "utf8")).split("\n");
      const slice = lines.slice(start - 1, end);
      returnedPaths.add(input.path);
      return {
        isError: false,
        text: slice.map((line, index) => `${start + index}: ${line}`).join("\n") || "(no lines in that range)",
      };
    },

    /** @param {{ text: string, paths: string[], ignore_case: boolean }} input */
    async search_code(input) {
      searches += 1;
      if (searches > MAX_SEARCHES) {
        return { isError: true, text: `at most ${MAX_SEARCHES} searches per package` };
      }
      if (typeof input.text !== "string" || input.text === "") {
        return { isError: true, text: "text must be a non-empty string" };
      }
      const targets = input.paths.length === 0 ? [...allowed] : input.paths;
      for (const target of targets) {
        const problem = await checkPath(target);
        if (problem) {
          return { isError: true, text: problem };
        }
      }
      const needle = input.ignore_case ? input.text.toLowerCase() : input.text;
      const matches = [];
      for (const target of targets) {
        const lines = (await readFile(path.join(root, target), "utf8")).split("\n");
        lines.forEach((line, index) => {
          const haystack = input.ignore_case ? line.toLowerCase() : line;
          if (haystack.includes(needle) && matches.length < MAX_MATCHES) {
            matches.push(`${target}:${index + 1}: ${line}`);
            returnedPaths.add(target);
          }
        });
      }
      return { isError: false, text: matches.length ? matches.join("\n") : "no matches" };
    },

    /** @param {{ package: string, version: string }} input */
    async read_release_notes(input) {
      const notes = releaseNotes[`${input.package}@${input.version}`];
      if (notes === undefined) {
        return { isError: true, text: `no release notes were fetched for ${input.package}@${input.version}` };
      }
      return { isError: false, text: notes };
    },
  };

  return {
    definitions: TOOL_DEFINITIONS,
    returnedPaths,
    /**
     * @param {string} name
     * @param {any} input
     * @returns {Promise<{ isError: boolean, text: string }>}
     */
    async run(name, input) {
      const handler = handlers[/** @type {keyof typeof handlers} */ (name)];
      if (!handler) {
        return { isError: true, text: `unknown tool ${name}` };
      }
      try {
        return await handler(input ?? {});
      } catch (error) {
        return { isError: true, text: `tool failed: ${error instanceof Error ? error.message : String(error)}` };
      }
    },
  };
}
