import type { SecurityReviewResult } from "../engine/reviewEngine.js";

export function renderMarkdownReport(result: SecurityReviewResult): string {
  const lines: string[] = [];
  lines.push("# Security Review Report");
  lines.push("");
  lines.push(`Mode: ${result.mode}`);
  lines.push(`Scanners: ${result.scanners.join(", ")}`);
  lines.push(`Total findings: ${result.summary.totalFindings}`);
  lines.push(`Confirmed: ${result.summary.confirmed}`);
  lines.push(`Needs review: ${result.summary.needsReview}`);
  lines.push(`Suppressed: ${result.summary.suppressed}`);
  lines.push("");
  lines.push(`Posture: ${result.posture.grade} (${result.posture.score}/100)`);
  if (result.posture.topRisks.length > 0) {
    lines.push("Top risks:");
    for (const risk of result.posture.topRisks) {
      lines.push(`- ${risk}`);
    }
  }
  lines.push("");

  if (result.warnings && result.warnings.length > 0) {
    lines.push("Warnings:");
    lines.push("");
    for (const warning of result.warnings) {
      lines.push(`- ${warning}`);
    }
    lines.push("");
  }

  if (result.findings.length === 0) {
    lines.push("No findings were reported by the enabled scanners.");
    return lines.join("\n");
  }

  for (const finding of result.findings) {
    lines.push(`## ${finding.title}`);
    lines.push("");
    lines.push(`- ID: ${finding.id}`);
    lines.push(`- Severity: ${finding.severity}`);
    lines.push(`- Confidence: ${finding.confidence}`);
    lines.push(`- Status: ${finding.status}`);
    lines.push(`- Location: ${finding.location.file}:${finding.location.startLine}-${finding.location.endLine}`);
    lines.push(`- CWE: ${finding.cwe.join(", ")}`);
    lines.push(`- OWASP: ${finding.owasp.join(", ")}`);
    lines.push("");
    lines.push("Evidence:");
    lines.push("");
    lines.push("```text");
    lines.push(finding.evidence.snippet);
    lines.push("```");
    lines.push("");
    lines.push(`Reasoning: ${finding.evidence.reasoning}`);
    lines.push("");
    if (finding.evidence.trace && finding.evidence.trace.length > 0) {
      lines.push("Trace:");
      for (const step of finding.evidence.trace) {
        lines.push(`- ${step.kind}: ${step.file}:${step.line} — ${step.label}`);
      }
      lines.push("");
    }
    lines.push(`Exploit scenario: ${finding.exploitScenario}`);
    lines.push("");
    lines.push(`Recommended fix: ${finding.recommendation}`);
    lines.push("");
  }

  return lines.join("\n");
}
