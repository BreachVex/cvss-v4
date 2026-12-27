import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { handle } from "../src/mcp.ts";

const CRITICAL = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N";
const REPORT = {
  vector: CRITICAL, score: 9.3, severity: "Critical", nomenclature: "CVSS-B", macroVector: "000200",
};
const cli = fileURLToPath(new URL("../src/cli.ts", import.meta.url));
const run = (args: string[], input = "") =>
  spawnSync(process.execPath, [cli, ...args], { input, encoding: "utf8" });

const META = {
  "io.modelcontextprotocol/protocolVersion": "2026-07-28",
  "io.modelcontextprotocol/clientCapabilities": {},
};
const ask = (method: string, params?: object) =>
  handle(JSON.stringify({ jsonrpc: "2.0", id: 1, method, params })) as any;
const call = (vector: unknown, meta?: object) =>
  ask("tools/call", { name: "score_cvss_v4", arguments: { vector }, ...(meta && { _meta: meta }) });

test("cli: prints a score, or JSON", () => {
  const text = run([CRITICAL]);
  assert.equal(text.stdout, `9.3 Critical CVSS-B ${CRITICAL}\n`);
  assert.equal(text.status, 0);
  assert.deepEqual(JSON.parse(run(["--json", CRITICAL]).stdout), REPORT);
});

test("cli: explains an invalid vector and exits with 1", () => {
  const { status, stdout, stderr } = run(["CVSS:4.0/AV:Z"]);
  assert.equal(status, 1);
  assert.equal(stdout, "");
  assert.match(stderr, /Illegal value for AV: "Z"/);
});

test("cli: wrong usage exits with 2", () => {
  assert.equal(run([]).status, 2);
  assert.equal(run(["--nope", CRITICAL]).status, 2);
});

test("cli: scores valid vectors even when another one is invalid", () => {
  const { status, stdout } = run(["bad", CRITICAL]);
  assert.equal(status, 1);
  assert.match(stdout, /^9\.3 /);
});

test("mcp 2026-07-28: discovers, lists and calls without a handshake", () => {
  const discovered = ask("server/discover", { _meta: META }).result;
  assert.deepEqual(discovered.supportedVersions, ["2026-07-28"]);
  assert.equal(discovered.resultType, "complete");
  assert.equal(typeof discovered.ttlMs, "number");
  const listed = ask("tools/list", { _meta: META }).result;
  assert.deepEqual(listed.tools.map((tool: any) => tool.name), ["score_cvss_v4"]);
  assert.equal(listed.cacheScope, "public");
  const { result } = call(CRITICAL, META);
  assert.deepEqual(result.structuredContent, REPORT);
  assert.equal(result.resultType, "complete");
});

test("mcp 2026-07-28: names the supported versions when it refuses one", () => {
  const { error } = ask("tools/list", {
    _meta: { ...META, "io.modelcontextprotocol/protocolVersion": "1900-01-01" },
  });
  assert.equal(error.code, -32022);
  assert.deepEqual(error.data, { supported: ["2026-07-28"], requested: "1900-01-01" });
});

test("mcp, earlier versions: negotiates with initialize", () => {
  assert.equal(ask("initialize", { protocolVersion: "2025-06-18" }).result.protocolVersion, "2025-06-18");
  assert.equal(ask("initialize", { protocolVersion: "1999-01-01" }).result.protocolVersion, "2025-11-25");
  assert.deepEqual(ask("ping").result, {});
  assert.equal(ask("tools/list").result.tools.length, 1);
  assert.deepEqual(call(CRITICAL).result.structuredContent, REPORT);
});

test("mcp: returns a bad vector as a tool error the model can read", () => {
  const { result } = call(CRITICAL.replace("AV:N", "AV:Z"));
  assert.equal(result.isError, true);
  assert.match(result.content[0].text, /Illegal value for AV/);
  assert.equal(call(42).result.isError, true);
  assert.equal(ask("tools/call", { name: "score_cvss_v4" }).result.isError, true);
});

test("mcp: protocol errors", () => {
  assert.equal((handle("{") as any).error.code, -32700);
  assert.equal((handle("[]") as any).error.code, -32600);
  assert.equal((handle('{"jsonrpc":"2.0","id":null,"method":"ping"}') as any).error.code, -32600);
  assert.equal(ask("nope").error.code, -32601);
  assert.equal(ask("server/discover").error.code, -32602);
  assert.equal(ask("tools/call", { name: "other" }).error.code, -32602);
  assert.equal(handle('{"jsonrpc":"2.0","method":"notifications/initialized"}'), undefined);
});

test("mcp: writes one JSON message per line and stops when input closes", () => {
  const lines = [
    { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-11-25" } },
    { jsonrpc: "2.0", method: "notifications/initialized" },
    { jsonrpc: "2.0", id: 2, method: "tools/list" },
  ];
  const { status, stdout, stderr } = run(["mcp"], `${lines.map((l) => JSON.stringify(l)).join("\n")}\n`);
  assert.equal(status, 0);
  assert.equal(stderr, "");
  assert.deepEqual(stdout.trim().split("\n").map((line) => JSON.parse(line).id), [1, 2]);
});
