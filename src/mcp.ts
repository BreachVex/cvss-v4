/**
 * A Model Context Protocol server over stdio, without dependencies.
 *
 * It serves both generations of the protocol:
 * - 2026-07-28, stateless: every request carries its version in `_meta`;
 * - 2025-11-25 and earlier: the client opens with `initialize`.
 */
import { readFileSync } from "node:fs";
import { createInterface } from "node:readline";
import { report } from "./report.ts";

const MODERN_VERSIONS = ["2026-07-28"];
const LEGACY_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
const VERSION_KEY = "io.modelcontextprotocol/protocolVersion";

const { version } = JSON.parse(
  readFileSync(new URL("../package.json", import.meta.url), "utf8"),
) as { version: string };
const SERVER_INFO = { name: "cvss-v4", version };
const CAPABILITIES = { tools: {} };
const INSTRUCTIONS =
  "Scores CVSS v4.0 vectors with the same result as the official FIRST engine. " +
  "Choose the metric values from evidence, then call the tool. Never compute or estimate a score yourself.";

const TOOLS = [
  {
    name: "score_cvss_v4",
    title: "Score a CVSS v4.0 vector",
    description:
      "Returns the score, severity, nomenclature and macrovector of a CVSS v4.0 vector string. " +
      "Rejects invalid vectors and says why. Does not accept CVSS v3 vectors and does not convert them.",
    inputSchema: {
      type: "object",
      properties: {
        vector: {
          type: "string",
          description:
            "A full vector with its prefix, metrics in the order of the specification. " +
            "Example: CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        },
      },
      required: ["vector"],
      additionalProperties: false,
    },
    outputSchema: {
      type: "object",
      properties: {
        vector: { type: "string" },
        score: { type: "number", minimum: 0, maximum: 10 },
        severity: { enum: ["None", "Low", "Medium", "High", "Critical"] },
        nomenclature: { enum: ["CVSS-B", "CVSS-BT", "CVSS-BE", "CVSS-BTE"] },
        macroVector: { type: "string" },
      },
      required: ["vector", "score", "severity", "nomenclature", "macroVector"],
    },
    annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  },
];

type Json = Record<string, unknown>;

class RpcError extends Error {
  readonly code: number;
  readonly data: unknown;
  constructor(code: number, message: string, data?: unknown) {
    super(message);
    this.code = code;
    this.data = data;
  }
}

const isObject = (value: unknown): value is Json =>
  typeof value === "object" && value !== null && !Array.isArray(value);

function callTool(params: Json): Json {
  if (params["name"] !== "score_cvss_v4") {
    throw new RpcError(-32602, `Unknown tool: ${String(params["name"])}`);
  }
  const vector = isObject(params["arguments"]) ? params["arguments"]["vector"] : undefined;
  // A bad vector is a tool error, not a protocol error, so the model can read it and retry.
  try {
    if (typeof vector !== "string") throw new Error('"vector" must be a string');
    const result = report(vector);
    return {
      content: [{ type: "text", text: JSON.stringify(result) }],
      structuredContent: result,
      isError: false,
    };
  } catch (error) {
    return { content: [{ type: "text", text: (error as Error).message }], isError: true };
  }
}

function dispatch(method: string, params: Json): Json {
  const meta = isObject(params["_meta"]) ? params["_meta"] : {};
  const requested = meta[VERSION_KEY];
  const modern = requested !== undefined || method === "server/discover";

  if (modern) {
    if (typeof requested !== "string") {
      throw new RpcError(-32602, `Missing _meta field: ${VERSION_KEY}`);
    }
    if (!MODERN_VERSIONS.includes(requested)) {
      throw new RpcError(-32022, "Unsupported protocol version", {
        supported: MODERN_VERSIONS,
        requested,
      });
    }
    const cache = { ttlMs: 3_600_000, cacheScope: "public" };
    const complete = (result: Json): Json => ({
      resultType: "complete",
      ...result,
      _meta: { "io.modelcontextprotocol/serverInfo": SERVER_INFO },
    });
    switch (method) {
      case "server/discover":
        return complete({
          supportedVersions: MODERN_VERSIONS,
          capabilities: CAPABILITIES,
          instructions: INSTRUCTIONS,
          ...cache,
        });
      case "tools/list":
        return complete({ tools: TOOLS, ...cache });
      case "tools/call":
        return complete(callTool(params));
    }
  } else {
    switch (method) {
      case "initialize": {
        const wanted = params["protocolVersion"];
        return {
          protocolVersion:
            typeof wanted === "string" && LEGACY_VERSIONS.includes(wanted) ? wanted : LEGACY_VERSIONS[0],
          capabilities: CAPABILITIES,
          serverInfo: SERVER_INFO,
          instructions: INSTRUCTIONS,
        };
      }
      case "ping":
        return {};
      case "tools/list":
        return { tools: TOOLS };
      case "tools/call":
        return callTool(params);
    }
  }
  throw new RpcError(-32601, `Method not found: ${method}`);
}

/** Answers one line of JSON-RPC. Returns `undefined` when no answer is due. */
export function handle(line: string): Json | undefined {
  let message: unknown;
  try {
    message = JSON.parse(line);
  } catch {
    return { jsonrpc: "2.0", error: { code: -32700, message: "Parse error" } };
  }
  if (!isObject(message) || typeof message["method"] !== "string") {
    return { jsonrpc: "2.0", error: { code: -32600, message: "Invalid request" } };
  }
  const id = message["id"];
  if (id === undefined) return undefined; // Notification
  if (typeof id !== "string" && typeof id !== "number") {
    return { jsonrpc: "2.0", error: { code: -32600, message: "The id must be a string or a number" } };
  }
  try {
    const params = isObject(message["params"]) ? message["params"] : {};
    return { jsonrpc: "2.0", id, result: dispatch(message["method"], params) };
  } catch (error) {
    if (!(error instanceof RpcError)) throw error;
    const { code, message: text, data } = error;
    return { jsonrpc: "2.0", id, error: { code, message: text, ...(data === undefined ? {} : { data }) } };
  }
}

/** Serves requests from standard input until it closes. */
export async function serve(): Promise<void> {
  for await (const line of createInterface({ input: process.stdin })) {
    if (line.trim() === "") continue;
    const answer = handle(line);
    if (answer) process.stdout.write(`${JSON.stringify(answer)}\n`);
  }
}
