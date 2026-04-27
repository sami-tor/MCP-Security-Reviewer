import type { Finding, Severity } from "../core/finding.js";
import type { SecurityReviewResult } from "../engine/reviewEngine.js";

interface SarifResult {
  ruleId: string;
  level: "error" | "warning" | "note";
  message: { text: string };
  locations: Array<{
    physicalLocation: {
      artifactLocation: { uri: string };
      region: { startLine: number; endLine: number };
    };
  }>;
}

function severityToSarifLevel(severity: Severity): "error" | "warning" | "note" {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "note";
}

function ruleIdForFinding(finding: Finding): string {
  return finding.metadata?.ruleId ?? finding.category;
}

function sarifResultForFinding(finding: Finding): SarifResult {
  return {
    ruleId: ruleIdForFinding(finding),
    level: severityToSarifLevel(finding.severity),
    message: {
      text: `${finding.title}: ${finding.evidence.reasoning}`
    },
    locations: [{
      physicalLocation: {
        artifactLocation: { uri: finding.location.file },
        region: {
          startLine: finding.location.startLine,
          endLine: finding.location.endLine
        }
      }
    }]
  };
}

export function renderSarifReport(result: SecurityReviewResult) {
  const rules = new Map<string, Finding>();
  for (const finding of result.findings) {
    rules.set(ruleIdForFinding(finding), finding);
  }

  return {
    version: "2.1.0",
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    runs: [{
      tool: {
        driver: {
          name: "mcp-security-reviewer",
          informationUri: "https://github.com/anthropics/claude-code",
          rules: [...rules.entries()].map(([id, finding]) => ({
            id,
            name: finding.title,
            shortDescription: { text: finding.title },
            fullDescription: { text: finding.evidence.reasoning },
            help: { text: finding.recommendation },
            properties: {
              category: finding.category,
              severity: finding.severity,
              confidence: finding.confidence,
              cwe: finding.cwe,
              owasp: finding.owasp
            }
          }))
        }
      },
      results: result.findings.map(sarifResultForFinding)
    }]
  };
}
