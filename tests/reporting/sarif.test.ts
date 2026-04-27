import { describe, expect, it } from "vitest";
import { createFinding } from "../../src/core/finding.js";
import { renderSarifReport } from "../../src/reporting/sarif.js";
import type { SecurityReviewResult } from "../../src/engine/reviewEngine.js";

function review(): SecurityReviewResult {
  const finding = createFinding({
    id: "one",
    title: "High risk",
    severity: "high",
    confidence: "high",
    status: "confirmed",
    category: "command_injection",
    cwe: ["CWE-78"],
    owasp: ["A03:2021-Injection"],
    location: { file: "src/app.ts", startLine: 7, endLine: 7 },
    evidence: { snippet: "exec(input)", reasoning: "Shell execution uses input." },
    exploitScenario: "test",
    recommendation: "test",
    fixConfidence: "high",
    metadata: { scanner: "test", ruleId: "command-rule", tags: ["test"] }
  });
  return {
    schemaVersion: "1.0.0",
    mode: "local",
    repoPath: "/repo",
    scanners: ["test"],
    summary: { totalFindings: 1, bySeverity: { critical: 0, high: 1, medium: 0, low: 0, info: 0 }, confirmed: 1, needsReview: 0, suppressed: 0 },
    findings: [finding],
    posture: { score: 70, grade: "C", topRisks: [], recommendedNextSteps: [] }
  };
}

describe("SARIF report", () => {
  it("renders findings as SARIF results", () => {
    const sarif = renderSarifReport(review());
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0]?.results[0]?.ruleId).toBe("command-rule");
    expect(sarif.runs[0]?.results[0]?.level).toBe("error");
    expect(sarif.runs[0]?.results[0]?.locations[0]?.physicalLocation.artifactLocation.uri).toBe("src/app.ts");
  });
});
