import { describe, expect, it } from "vitest";
import { createFinding } from "../../src/core/finding.js";
import { calculateSecurityPosture } from "../../src/engine/posture.js";

function finding(severity: "critical" | "high" | "medium" | "low" | "info") {
  return createFinding({
    id: `finding-${severity}`,
    title: `${severity} risk`,
    severity,
    confidence: "high",
    status: "confirmed",
    category: severity,
    cwe: ["CWE-1"],
    owasp: ["A01:2021-Broken Access Control"],
    location: { file: "src/app.ts", startLine: 1, endLine: 1 },
    evidence: { snippet: "test", reasoning: "test" },
    exploitScenario: "test",
    recommendation: "test",
    fixConfidence: "high"
  });
}

describe("security posture", () => {
  it("returns an excellent grade for no findings", () => {
    const posture = calculateSecurityPosture([]);
    expect(posture.grade).toBe("A");
    expect(posture.score).toBe(100);
  });

  it("lowers score for high impact confirmed findings", () => {
    const posture = calculateSecurityPosture([finding("critical"), finding("high"), finding("medium")]);
    expect(posture.score).toBeLessThan(60);
    expect(posture.topRisks[0]).toContain("CRITICAL");
  });
});
