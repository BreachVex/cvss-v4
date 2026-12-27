/** Every CVSS v4.0 metric and its legal values, in the order the specification requires. */
export const METRICS = {
  AV: ["N", "A", "L", "P"],
  AC: ["L", "H"],
  AT: ["N", "P"],
  PR: ["N", "L", "H"],
  UI: ["N", "P", "A"],
  VC: ["H", "L", "N"],
  VI: ["H", "L", "N"],
  VA: ["H", "L", "N"],
  SC: ["H", "L", "N"],
  SI: ["H", "L", "N"],
  SA: ["H", "L", "N"],
  E: ["X", "A", "P", "U"],
  CR: ["X", "H", "M", "L"],
  IR: ["X", "H", "M", "L"],
  AR: ["X", "H", "M", "L"],
  MAV: ["X", "N", "A", "L", "P"],
  MAC: ["X", "L", "H"],
  MAT: ["X", "N", "P"],
  MPR: ["X", "N", "L", "H"],
  MUI: ["X", "N", "P", "A"],
  MVC: ["X", "H", "L", "N"],
  MVI: ["X", "H", "L", "N"],
  MVA: ["X", "H", "L", "N"],
  MSC: ["X", "H", "L", "N"],
  MSI: ["X", "S", "H", "L", "N"],
  MSA: ["X", "S", "H", "L", "N"],
  S: ["X", "N", "P"],
  AU: ["X", "N", "Y"],
  R: ["X", "A", "U", "I"],
  V: ["X", "D", "C"],
  RE: ["X", "L", "M", "H"],
  U: ["X", "Clear", "Green", "Amber", "Red"],
} as const;

export type Metric = keyof typeof METRICS;
export type MetricValue<M extends Metric> = (typeof METRICS)[M][number];
export type BaseMetric =
  | "AV" | "AC" | "AT" | "PR" | "UI"
  | "VC" | "VI" | "VA" | "SC" | "SI" | "SA";

/** The eleven base metrics are required. An absent optional metric means "Not Defined" (X). */
export type CvssMetrics = { [M in BaseMetric]: MetricValue<M> } & {
  [M in Exclude<Metric, BaseMetric>]?: MetricValue<M>;
};

export class CvssVectorError extends Error {
  override name = "CvssVectorError";
}

const PREFIX = "CVSS:4.0";
const ORDER = Object.keys(METRICS) as Metric[];
const BASE_COUNT = 11;
const POSITION = new Map<string, number>(ORDER.map((metric, i) => [metric, i]));

/**
 * Parses a vector string. Throws `CvssVectorError` on a wrong prefix, an unknown
 * or repeated metric, a wrong order, an illegal value or a missing base metric.
 */
export function parse(vector: string): CvssMetrics {
  const parts = vector.split("/");
  if (parts.shift() !== PREFIX) {
    throw new CvssVectorError(`A CVSS v4.0 vector starts with "${PREFIX}/"`);
  }
  const metrics: Record<string, string> = {};
  let previous = -1;
  for (const part of parts) {
    const colon = part.indexOf(":");
    const name = part.slice(0, Math.max(colon, 0));
    const value = part.slice(colon + 1);
    const position = POSITION.get(name);
    if (position === undefined) {
      throw new CvssVectorError(`Unknown metric in "${part}"`);
    }
    if (position <= previous) {
      throw new CvssVectorError(`Metric ${name} is repeated or out of order`);
    }
    if (!(METRICS[name as Metric] as readonly string[]).includes(value)) {
      throw new CvssVectorError(`Illegal value for ${name}: "${value}"`);
    }
    metrics[name] = value;
    previous = position;
  }
  const missing = ORDER.slice(0, BASE_COUNT).filter((name) => !(name in metrics));
  if (missing.length > 0) {
    throw new CvssVectorError(`Missing base metrics: ${missing.join(", ")}`);
  }
  return metrics as CvssMetrics;
}

/** Serializes metrics in the order the specification requires. "Not Defined" values are left out. */
export function stringify(metrics: CvssMetrics): string {
  const parts: string[] = [PREFIX];
  for (const name of ORDER) {
    const value = metrics[name];
    if (value !== undefined && value !== "X") parts.push(`${name}:${value}`);
  }
  return parts.join("/");
}
