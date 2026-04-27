import { describe, expect, it } from "vitest";
import { createFinding } from "../../src/core/finding.js";
import { renderMarkdownReport } from "../../src/reporting/markdown.js";

describe("markdown reporter", () => {
  it("renders summary and fix guidance", () => {
    const markdown = renderMarkdownReport({
      schemaVersion: "1.0.0",
      mode: "local",
      repoPath: "/repo",
      scanners: ["js-ts-ast"],
      summary: {
        totalFindings: 1,
        bySeverity: { critical: 0, high: 1, medium: 0, low: 0, info: 0 },
        confirmed: 1,
        needsReview: 0,
        suppressed: 0
      },
      posture: { score: 70, grade: "C", topRisks: [], recommendedNextSteps: [] },
      findings: [createFinding({
        id: "command-injection:src/run.ts:1",
        title: "Shell command built from dynamic input",
        severity: "high",
        confidence: "high",
        status: "confirmed",
        category: "command_injection",
        cwe: ["CWE-78"],
        owasp: ["A03:2021-Injection"],
        location: { file: "src/run.ts", startLine: 1, endLine: 1 },
        evidence: { snippet: "exec(`git ${branch}`)", reasoning: "Dynamic shell command." },
        exploitScenario: "An attacker can inject shell metacharacters.",
        recommendation: "Use execFile with an argument array.",
        fixConfidence: "high"
      })]
    });

    expect(markdown).toContain("# Security Review Report");
    expect(markdown).toContain("Shell command built from dynamic input");
    expect(markdown).toContain("Use execFile with an argument array.");
  });
});
