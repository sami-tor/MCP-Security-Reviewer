import { normalizeConfidenceRank, normalizeSeverityRank, type Finding } from "../core/finding.js";

export interface SecurityPosture {
  score: number;
  grade: "A" | "B" | "C" | "D" | "F";
  topRisks: string[];
  recommendedNextSteps: string[];
}

function gradeForScore(score: number): SecurityPosture["grade"] {
  if (score >= 90) return "A";
  if (score >= 75) return "B";
  if (score >= 60) return "C";
  if (score >= 40) return "D";
  return "F";
}

function penaltyForFinding(finding: Finding): number {
  const severityPenalty = normalizeSeverityRank(finding.severity) * 4;
  const confidencePenalty = normalizeConfidenceRank(finding.confidence) * 2;
  const confirmedPenalty = finding.status === "confirmed" ? 4 : 1;
  return severityPenalty + confidencePenalty + confirmedPenalty;
}

export function calculateSecurityPosture(findings: Finding[], suppressedFindings: Finding[] = []): SecurityPosture {
  const categories = new Set(findings.map((finding) => finding.category));
  const penalty = findings.reduce((total, finding) => total + penaltyForFinding(finding), 0) + categories.size * 2;
  const score = Math.max(0, Math.min(100, 100 - penalty));
  const topRisks = findings.slice(0, 5).map((finding) => `${finding.severity.toUpperCase()}: ${finding.title} (${finding.location.file}:${finding.location.startLine})`);
  const recommendedNextSteps = topRisks.length === 0
    ? ["Keep local scanning enabled and review new findings before release."]
    : [
      "Fix confirmed critical and high severity findings first.",
      "Review needs_review findings with source-to-sink traces before accepting risk.",
      "Regenerate the baseline only after validating each suppressed finding."
    ];

  if (suppressedFindings.length > 0) {
    recommendedNextSteps.push("Review suppressed findings regularly and remove expired accepted risks.");
  }

  return {
    score,
    grade: gradeForScore(score),
    topRisks,
    recommendedNextSteps
  };
}
