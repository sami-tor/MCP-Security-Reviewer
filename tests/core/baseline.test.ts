import { describe, expect, it } from "vitest";
import { applyBaseline, baselineForFindings } from "../../src/core/baseline.js";
import { createFinding } from "../../src/core/finding.js";

function finding(id: string) {
  return createFinding({
    id,
    title: "Finding",
    severity: "high",
    confidence: "high",
    status: "confirmed",
    category: "test",
    cwe: ["CWE-1"],
    owasp: ["A01:2021-Broken Access Control"],
    location: { file: "src/app.ts", startLine: 1, endLine: 1 },
    evidence: { snippet: "test", reasoning: "test" },
    exploitScenario: "test",
    recommendation: "test",
    fixConfidence: "high"
  });
}

describe("baseline", () => {
  it("suppresses active finding IDs", () => {
    const result = applyBaseline([finding("one"), finding("two")], [{ id: "one" }], new Date("2026-01-01T00:00:00Z"));
    expect(result.activeFindings.map((item) => item.id)).toEqual(["two"]);
    expect(result.suppressedFindings.map((item) => item.id)).toEqual(["one"]);
  });

  it("does not apply expired suppressions", () => {
    const result = applyBaseline([finding("one")], [{ id: "one", expires: "2025-01-01" }], new Date("2026-01-01T00:00:00Z"));
    expect(result.activeFindings).toHaveLength(1);
    expect(result.suppressedFindings).toHaveLength(0);
  });

  it("generates suggest-only baseline JSON", () => {
    expect(baselineForFindings([finding("one")])).toEqual({ suppressions: [{ id: "one", reason: "accepted risk" }] });
  });
});
