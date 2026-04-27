export const FINDING_SCHEMA_VERSION = "1.0.0" as const;

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Confidence = "high" | "medium" | "low";
export type FindingStatus = "confirmed" | "needs_review";

export interface FindingLocation {
  file: string;
  startLine: number;
  endLine: number;
}

export interface FindingTraceStep {
  kind: "source" | "propagation" | "sink" | "sanitizer";
  file: string;
  line: number;
  label: string;
}

export interface FindingEvidence {
  snippet: string;
  reasoning: string;
  trace?: FindingTraceStep[];
}

export interface FindingMetadata {
  scanner: string;
  ruleId: string;
  tags: string[];
  firstPartyOnly?: boolean;
  riskScore?: number;
}

export interface FindingInput {
  id: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  status: FindingStatus;
  category: string;
  cwe: string[];
  owasp: string[];
  location: FindingLocation;
  evidence: FindingEvidence;
  exploitScenario: string;
  recommendation: string;
  fixConfidence: Confidence;
  metadata?: FindingMetadata;
}

export interface Finding extends FindingInput {
  schemaVersion: typeof FINDING_SCHEMA_VERSION;
}

const severityRanks: Record<Severity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1
};

const confidenceRanks: Record<Confidence, number> = {
  high: 3,
  medium: 2,
  low: 1
};

export function createFinding(input: FindingInput): Finding {
  return {
    schemaVersion: FINDING_SCHEMA_VERSION,
    ...input
  };
}

export function normalizeSeverityRank(severity: Severity): number {
  return severityRanks[severity];
}

export function normalizeConfidenceRank(confidence: Confidence): number {
  return confidenceRanks[confidence];
}

export function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort((left, right) => {
    const severityDelta = normalizeSeverityRank(right.severity) - normalizeSeverityRank(left.severity);
    if (severityDelta !== 0) return severityDelta;

    const confidenceDelta = normalizeConfidenceRank(right.confidence) - normalizeConfidenceRank(left.confidence);
    if (confidenceDelta !== 0) return confidenceDelta;

    return left.id.localeCompare(right.id);
  });
}
