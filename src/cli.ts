#!/usr/bin/env node
import { report } from "./report.ts";
import { CvssVectorError } from "./vector.ts";

const USAGE = `Usage:
  cvss-v4 [--json] <vector>...   Score one or more CVSS v4.0 vectors
  cvss-v4 mcp                    Start the MCP server on standard input and output

Exit codes: 0 success, 1 invalid vector, 2 wrong usage.`;

const args = process.argv.slice(2);

if (args[0] === "mcp" && args.length === 1) {
  const { serve } = await import("./mcp.ts");
  await serve();
} else if (args.includes("--help") || args.includes("-h")) {
  console.log(USAGE);
} else {
  const json = args.includes("--json");
  const vectors = args.filter((arg) => arg !== "--json");
  if (vectors.length === 0 || vectors.some((arg) => arg.startsWith("-"))) {
    console.error(USAGE);
    process.exitCode = 2;
  } else {
    for (const vector of vectors) {
      try {
        const result = report(vector);
        console.log(
          json ? JSON.stringify(result) : `${result.score.toFixed(1)} ${result.severity} ${result.nomenclature} ${result.vector}`,
        );
      } catch (error) {
        if (!(error instanceof CvssVectorError)) throw error;
        console.error(`${vector}: ${error.message}`);
        process.exitCode = 1;
      }
    }
  }
}
