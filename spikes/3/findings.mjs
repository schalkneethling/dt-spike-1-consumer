// The structured final answer: the `output_config.format` object the probe
// sends, and the checks code runs on the answer.
//
// Shape source: the structured-outputs page, saved 2026-12-16 from
// https://platform.claude.com/docs/en/build-with-claude/structured-outputs.md:
// "Using a raw JSON schema" and "Using both features together" give
// `output_config: { format: { type: "json_schema", schema } }`, sent alongside
// `tools` with `strict: true`; "JSON Schema limitations" allows `enum`,
// `anyOf` (not beside `type` in the same schema object), `null`, and
// requires `additionalProperties: false` on every object; "Schema complexity
// limits" caps strict tools at 20, optional parameters at 24 and union-typed
// parameters at 16 across the request. With the three tools, this request
// has 3 strict tools, 0 optional parameters and 1 union (`workaround`). The
// claude-api skill (python/claude-api/tool-use.md) shows the same shape. The
// fields follow the plan's `Finding` typedef (section 3.3).

const KINDS = ["breaking", "security", "deprecation", "feature", "fix", "routine"];
const IMPACTS = ["impacts", "does-not-impact", "unable-to-determine", "not-applicable"];
const CONFIDENCE = ["high", "medium", "low"];

const location = {
  type: "object",
  properties: {
    path: { type: "string" },
    line: { type: "integer" },
  },
  required: ["path", "line"],
  additionalProperties: false,
};

export const FINDINGS_SCHEMA = {
  type: "object",
  properties: {
    findings: {
      type: "array",
      items: {
        type: "object",
        properties: {
          itemId: { type: "string" },
          kind: { type: "string", enum: KINDS },
          impact: { type: "string", enum: IMPACTS },
          evidence: { type: "array", items: location },
          searched: { type: "array", items: { type: "string" } },
          explanation: { type: "string" },
          workaround: {
            anyOf: [
              {
                type: "object",
                properties: {
                  path: { type: "string" },
                  line: { type: "integer" },
                  confidence: { type: "string", enum: CONFIDENCE },
                },
                required: ["path", "line", "confidence"],
                additionalProperties: false,
              },
              { type: "null" },
            ],
          },
        },
        required: ["itemId", "kind", "impact", "evidence", "searched", "explanation", "workaround"],
        additionalProperties: false,
      },
    },
  },
  required: ["findings"],
  additionalProperties: false,
};

export const FINDINGS_FORMAT = { type: "json_schema", schema: FINDINGS_SCHEMA };

/**
 * Parses and checks the final answer. Rules from the plan (section 3.5): the
 * itemId must be one that was sent, each evidence path must be one a tool
 * returned in this loop, and an `impacts` verdict with no evidence is
 * downgraded to `unable-to-determine`. A finding that fails is dropped with
 * its reason.
 * @param {string} text  the concatenated text blocks of the final response
 * @param {{ itemIds: string[], returnedPaths: Set<string> }} context
 */
export function validateFindings(text, { itemIds, returnedPaths }) {
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (error) {
    return { ok: false, reason: `final text is not JSON: ${error instanceof Error ? error.message : error}` };
  }
  if (!parsed || !Array.isArray(parsed.findings)) {
    return { ok: false, reason: "final JSON has no findings array" };
  }
  const known = new Set(itemIds);
  const accepted = [];
  const dropped = [];
  for (const finding of parsed.findings) {
    const problem = shapeProblem(finding) ?? (known.has(finding.itemId) ? null : `unknown itemId ${finding.itemId}`);
    if (problem) {
      dropped.push({ finding, reason: problem });
      continue;
    }
    const unreturned = finding.evidence.filter((entry) => !returnedPaths.has(entry.path));
    if (unreturned.length > 0) {
      dropped.push({ finding, reason: `evidence path not returned by a tool: ${unreturned.map((entry) => entry.path).join(", ")}` });
      continue;
    }
    if (finding.impact === "impacts" && finding.evidence.length === 0) {
      accepted.push({ ...finding, impact: "unable-to-determine", downgraded: true });
      continue;
    }
    accepted.push(finding);
  }
  return { ok: true, findings: accepted, dropped };
}

/** @param {any} finding */
function shapeProblem(finding) {
  if (!finding || typeof finding !== "object") return "finding is not an object";
  if (typeof finding.itemId !== "string") return "itemId is not a string";
  if (!KINDS.includes(finding.kind)) return `kind ${finding.kind} is not allowed`;
  if (!IMPACTS.includes(finding.impact)) return `impact ${finding.impact} is not allowed`;
  if (!Array.isArray(finding.evidence)) return "evidence is not an array";
  for (const entry of finding.evidence) {
    if (!entry || typeof entry.path !== "string" || !Number.isInteger(entry.line)) return "evidence entry is malformed";
  }
  if (!Array.isArray(finding.searched)) return "searched is not an array";
  if (typeof finding.explanation !== "string") return "explanation is not a string";
  if (finding.workaround !== null) {
    const { workaround } = finding;
    if (typeof workaround?.path !== "string" || !Number.isInteger(workaround.line) || !CONFIDENCE.includes(workaround.confidence)) {
      return "workaround is malformed";
    }
  }
  return null;
}
