/**
 * Compares this library with the official CVSS v4.0 engine on every vector
 * published by the FIRST CVSS group. The files are downloaded, not bundled.
 * Each one is pinned to a commit and a SHA-256 before use.
 */
import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { CvssVectorError, macroVector, nomenclature, parse, score, severity } from "../src/index.ts";

const ENGINE = "https://raw.githubusercontent.com/RedHatProductSecurity/cvss-v4-calculator/b0930b7646be5892492df16ba81cd8d8423eb49a/";
const VECTORS = "https://raw.githubusercontent.com/FIRSTdotorg/cvss-resources/d766d0c8ab4368b67bf27dd0e411eb481f05fdbb/vectorFiles/";
const FILES = {
  "cvss40.cjs": [`${ENGINE}cvss40.js`, "f37de2e2f2714df37bf6e9122a7137b8b8d8350028bb3fd76f83fb9fceb5be4e"],
  "macro-scores": [`${VECTORS}macro-scores`, "b55926940d4fbb073a0d30a98d6983de93f4542209eee936a671713387f92213"],
  "base-threat-scores": [`${VECTORS}base-threat-scores`, "2695a9b8664608dbf589d48cc8f5cb3f136c7a20d180fa8a54787810c2566ba3"],
  "reference-scores": [`${VECTORS}reference-scores`, "3b60f12899249bf8b48e01ff0aba451f052a836b22c6a3ffd880b7a5cc2fea4f"],
};
const cache = fileURLToPath(new URL("../.cache/", import.meta.url));

async function load(name) {
  const [url, expected] = FILES[name];
  const path = cache + name;
  if (!existsSync(path)) {
    const response = await fetch(url);
    if (!response.ok) throw new Error(`${url}: HTTP ${response.status}`);
    await writeFile(path, Buffer.from(await response.arrayBuffer()));
  }
  const content = await readFile(path);
  const actual = createHash("sha256").update(content).digest("hex");
  if (actual !== expected) throw new Error(`${name}: unexpected SHA-256 ${actual}`);
  return content.toString("utf8");
}

await mkdir(cache, { recursive: true });
await load("cvss40.cjs");
const { CVSS40 } = createRequire(import.meta.url)(`${cache}cvss40.cjs`);

const valid = new Set();
const invalid = new Set();
for (const name of ["macro-scores", "base-threat-scores", "reference-scores"]) {
  for (const line of (await load(name)).split("\n")) {
    const match = line.match(/'vector': '([^']+)', 'score': ([^,]+)/);
    if (match) (match[2] === "'error'" ? invalid : valid).add(match[1]);
  }
}

const problems = [];
for (const vector of valid) {
  const official = new CVSS40(vector);
  const value = score(vector);
  if (
    value !== official.score ||
    severity(value) !== official.severity ||
    macroVector(vector) !== official.vector.equivalentClasses ||
    nomenclature(vector) !== official.vector.nomenclature
  ) {
    problems.push(`${vector}: official ${official.score}, here ${value}`);
  }
}
for (const vector of invalid) {
  try {
    parse(vector);
    problems.push(`${vector}: accepted, but invalid`);
  } catch (error) {
    if (!(error instanceof CvssVectorError)) throw error;
  }
}

console.log(`${valid.size} scored vectors, ${invalid.size} invalid vectors, ${problems.length} differences`);
if (problems.length > 0) {
  console.error(problems.slice(0, 20).join("\n"));
  process.exitCode = 1;
}
