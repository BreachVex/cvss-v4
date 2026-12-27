/**
 * CVSS v4.0 scoring. TypeScript port of the official implementation:
 * https://github.com/RedHatProductSecurity/cvss-v4-calculator/blob/main/cvss40.js
 * Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors (BSD-2-Clause,
 * see LICENSE).
 *
 * Specification: https://www.first.org/cvss/v4.0/specification-document (section 8.2)
 */
import { LOOKUP_TABLE, MAX_COMPOSED, MAX_SEVERITY, METRIC_LEVELS } from "./tables.ts";
import { parse, type CvssMetrics } from "./vector.ts";

export type Severity = "None" | "Low" | "Medium" | "High" | "Critical";
export type Nomenclature = "CVSS-B" | "CVSS-BT" | "CVSS-BE" | "CVSS-BTE";

/** Specification: undefined threat and requirement metrics count as the worst case. */
const WORST_CASE: Readonly<Record<string, string>> = { E: "A", CR: "H", IR: "H", AR: "H" };
const IMPACT_METRICS = ["VC", "VI", "VA", "SC", "SI", "SA"] as const;
const ENVIRONMENTAL_METRICS = [
  "CR", "IR", "AR", "MAV", "MAC", "MAT", "MPR", "MUI", "MVC", "MVI", "MVA", "MSC", "MSI", "MSA",
] as const;

/** The value that counts: the modified metric if set, else the base one, else the worst case. */
function effective(metrics: CvssMetrics, name: string): string {
  const values = metrics as unknown as Record<string, string | undefined>;
  const modified = values[`M${name}`];
  if (modified !== undefined && modified !== "X") return modified;
  const value = values[name] ?? "X";
  return value === "X" ? (WORST_CASE[name] ?? "X") : value;
}

/** The six equivalence-class digits (EQ1 to EQ6), for example "000200". */
export function macroVector(input: string | CvssMetrics): string {
  const metrics = typeof input === "string" ? parse(input) : input;
  const v = (name: string) => effective(metrics, name);

  const network = [v("AV"), v("PR"), v("UI")].filter((value) => value === "N").length;
  const eq1 = network === 3 ? 0 : network > 0 && v("AV") !== "P" ? 1 : 2;
  const eq2 = v("AC") === "L" && v("AT") === "N" ? 0 : 1;
  const eq3 =
    v("VC") === "H" && v("VI") === "H" ? 0
    : v("VC") === "H" || v("VI") === "H" || v("VA") === "H" ? 1
    : 2;
  const eq4 =
    v("SI") === "S" || v("SA") === "S" ? 0
    : v("SC") === "H" || v("SI") === "H" || v("SA") === "H" ? 1
    : 2;
  const eq5 = v("E") === "A" ? 0 : v("E") === "P" ? 1 : 2;
  const eq6 =
    (v("CR") === "H" && v("VC") === "H") ||
    (v("IR") === "H" && v("VI") === "H") ||
    (v("AR") === "H" && v("VA") === "H")
      ? 0
      : 1;
  return `${eq1}${eq2}${eq3}${eq4}${eq5}${eq6}`;
}

/** Severity distance of each metric to a highest-severity vector of the same class. */
function distancesTo(metrics: CvssMetrics, fragment: string): Record<string, number> {
  const distances: Record<string, number> = {};
  for (const part of fragment.split("/")) {
    if (part === "") continue;
    const [name, highest] = part.split(":") as [string, string];
    const levels = METRIC_LEVELS[name]!;
    distances[name] = levels[effective(metrics, name)]! - levels[highest]!;
  }
  return distances;
}

/** Sum of distances for one class, against the first highest-severity vector that dominates. */
function classDistance(
  metrics: CvssMetrics,
  candidates: readonly string[],
  names: readonly string[],
): number {
  let distances: Record<string, number> = {};
  for (const candidate of candidates) {
    distances = distancesTo(metrics, candidate);
    if (Object.values(distances).every((distance) => distance >= 0)) break;
  }
  return names.reduce((sum, name) => sum + distances[name]!, 0);
}

/** Round half up to one decimal, with the same epsilon as the official implementation. */
function round(value: number): number {
  return Math.round((value + 1e-6) * 10) / 10;
}

/** CVSS v4.0 score, from 0 to 10. */
export function score(input: string | CvssMetrics): number {
  const metrics = typeof input === "string" ? parse(input) : input;
  if (IMPACT_METRICS.every((name) => effective(metrics, name) === "N")) return 0;

  const macro = macroVector(metrics);
  const value = LOOKUP_TABLE[macro];
  if (value === undefined) throw new Error(`Unknown macrovector ${macro}`);
  const digits = [...macro].map(Number) as [number, number, number, number, number, number];
  const [eq1, eq2, eq3, eq4, eq5, eq6] = digits;

  /** Table score with some classes moved one level down. Undefined when no such row exists. */
  const lower = (...classes: number[]): number | undefined =>
    LOOKUP_TABLE[digits.map((digit, i) => (classes.includes(i + 1) ? digit + 1 : digit)).join("")];

  // EQ3 and EQ6 are scored together, because they are not independent.
  const lowerEq3Eq6 =
    eq6 === 1 ? lower(3)
    : eq3 === 0 ? Math.max(lower(6) ?? NaN, lower(3) ?? NaN)
    : lower(6);

  const steps: { next: number | undefined; distance: number; depth: number }[] = [
    {
      next: lower(1),
      distance: classDistance(metrics, MAX_COMPOSED.eq1[eq1]!, ["AV", "PR", "UI"]),
      depth: MAX_SEVERITY.eq1[eq1]!,
    },
    {
      next: lower(2),
      distance: classDistance(metrics, MAX_COMPOSED.eq2[eq2]!, ["AC", "AT"]),
      depth: MAX_SEVERITY.eq2[eq2]!,
    },
    {
      next: lowerEq3Eq6,
      distance: classDistance(metrics, MAX_COMPOSED.eq3[eq3]![String(eq6)]!, [
        "VC", "VI", "VA", "CR", "IR", "AR",
      ]),
      depth: MAX_SEVERITY.eq3eq6[eq3]![eq6]!,
    },
    {
      next: lower(4),
      distance: classDistance(metrics, MAX_COMPOSED.eq4[eq4]!, ["SC", "SI", "SA"]),
      depth: MAX_SEVERITY.eq4[eq4]!,
    },
    // EQ5 has a single metric: its distance to the highest severity is always 0.
    { next: lower(5), distance: 0, depth: MAX_SEVERITY.eq5[eq5]! },
  ];

  let total = 0;
  let count = 0;
  for (const { next, distance, depth } of steps) {
    if (next === undefined) continue;
    count += 1;
    total += (value - next) * (distance / (depth * 0.1));
  }
  const mean = count === 0 ? 0 : total / count;
  return round(Math.max(0, Math.min(10, value - mean)));
}

/** Qualitative rating of a score. */
export function severity(value: number): Severity {
  if (value === 0) return "None";
  if (value < 4) return "Low";
  if (value < 7) return "Medium";
  if (value < 9) return "High";
  return "Critical";
}

/** Which metric groups the score uses: base only, plus threat, plus environmental, or all three. */
export function nomenclature(input: string | CvssMetrics): Nomenclature {
  const metrics = typeof input === "string" ? parse(input) : input;
  const isSet = (name: keyof CvssMetrics) => (metrics[name] ?? "X") !== "X";
  const threat = isSet("E") ? "T" : "";
  const environmental = ENVIRONMENTAL_METRICS.some(isSet) ? "E" : "";
  return `CVSS-B${threat}${environmental}` as Nomenclature;
}
