import { macroVector, nomenclature, score, severity, type Nomenclature, type Severity } from "./score.ts";
import { parse, stringify } from "./vector.ts";

/** What the command line and the MCP server return for one vector. */
export interface Report {
  vector: string;
  score: number;
  severity: Severity;
  nomenclature: Nomenclature;
  macroVector: string;
}

export function report(vector: string): Report {
  const metrics = parse(vector.trim());
  const value = score(metrics);
  return {
    vector: stringify(metrics),
    score: value,
    severity: severity(value),
    nomenclature: nomenclature(metrics),
    macroVector: macroVector(metrics),
  };
}
