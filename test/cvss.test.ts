import assert from "node:assert/strict";
import { test } from "node:test";
import {
  CvssVectorError, macroVector, nomenclature, parse, score, severity, stringify,
} from "../src/index.ts";

const CRITICAL = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N";

// Expected scores come from the official engine. `npm run verify` covers the full set.
const SCORES: [string, number][] = [
  [CRITICAL, 9.3],
  ["CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", 10],
  ["CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", 0],
  ["CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N", 5.1],
  ["CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", 6.8],
  ["CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:H/SI:N/SA:N", 7.7],
  ["CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", 4.1],
  [`${CRITICAL}/E:U`, 8.1],
  // Rounding tie: 8.05 must become 8.1, not 8.0.
  ["CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:L/SC:H/SI:H/SA:H/E:U", 8.1],
];

for (const [vector, expected] of SCORES) {
  test(`scores ${vector} as ${expected}`, () => assert.equal(score(vector), expected));
}

test("accepts parsed metrics as well as strings", () => {
  assert.equal(score(parse(CRITICAL)), 9.3);
  assert.equal(macroVector(CRITICAL), "000200");
});

test("maps scores to severity bands", () => {
  const bands = [[0, "None"], [0.1, "Low"], [3.9, "Low"], [4, "Medium"], [6.9, "Medium"],
    [7, "High"], [8.9, "High"], [9, "Critical"], [10, "Critical"]] as const;
  for (const [value, expected] of bands) assert.equal(severity(value), expected);
});

test("names the metric groups in use", () => {
  assert.equal(nomenclature(CRITICAL), "CVSS-B");
  assert.equal(nomenclature(`${CRITICAL}/E:P`), "CVSS-BT");
  assert.equal(nomenclature(`${CRITICAL}/CR:H`), "CVSS-BE");
  assert.equal(nomenclature(`${CRITICAL}/E:P/CR:H`), "CVSS-BTE");
  assert.equal(nomenclature(`${CRITICAL}/E:X`), "CVSS-B");
});

test("round-trips a vector and drops Not Defined values", () => {
  assert.equal(stringify(parse(`${CRITICAL}/E:P/U:Red`)), `${CRITICAL}/E:P/U:Red`);
  assert.equal(stringify(parse(`${CRITICAL}/E:X`)), CRITICAL);
});

const INVALID: [string, string][] = [
  ["another version", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"],
  ["an empty string", ""],
  ["a missing base metric", "CVSS:4.0/AV:N/AC:L"],
  ["an illegal value", CRITICAL.replace("AV:N", "AV:Z")],
  ["Safety on a base metric", CRITICAL.replace("SI:N", "SI:S")],
  ["a repeated metric", `${CRITICAL}/E:A/E:P`],
  ["a wrong order", CRITICAL.replace("AV:N/AC:L", "AC:L/AV:N")],
  ["an unknown metric", `${CRITICAL}/ZZ:H`],
  ["a prototype key", `${CRITICAL}/__proto__:x`],
  ["a trailing slash", `${CRITICAL}/`],
];

for (const [label, vector] of INVALID) {
  test(`rejects ${label}`, () => assert.throws(() => score(vector), CvssVectorError));
}
