import { describe, expect, it } from "vitest";
import { createFinding, normalizeSeverityRank, type Finding } from "../../src/core/finding.js";

describe("finding schema", () => {
  it("creates a versioned finding with stable required fields", () => {
    const finding = createFinding({
      id: "command-injection:src/api/run.ts:42",
      title: "User-controlled input reaches shell command",
      severity: "high",
      confidence: "high",
      status: "confirmed",
      category: "command_injection",
      cwe: ["CWE-78"],
      owasp: ["A03:2021-Injection"],
      location: {
        file: "src/api/run.ts",
        startLine: 42,
        endLine: 42
      },
      evidence: {
        snippet: "exec(`git ${userArg}`)",
        reasoning: "A request-controlled value is interpolated into a shell command."
      },
      exploitScenario: "An attacker can inject shell metacharacters.",
      recommendation: "Use execFile or spawn with an argument array.",
      fixConfidence: "high"
    });

    expect(finding.schemaVersion).toBe("1.0.0");
    expect(finding.id).toBe("command-injection:src/api/run.ts:42");
    expect(finding.location.file).toBe("src/api/run.ts");
  });

  it("orders severity from critical to info", () => {
    expect(normalizeSeverityRank("critical")).toBeGreaterThan(normalizeSeverityRank("high"));
    expect(normalizeSeverityRank("high")).toBeGreaterThan(normalizeSeverityRank("medium"));
    expect(normalizeSeverityRank("medium")).toBeGreaterThan(normalizeSeverityRank("low"));
    expect(normalizeSeverityRank("low")).toBeGreaterThan(normalizeSeverityRank("info"));
  });

  it("keeps status limited to confirmed or needs_review", () => {
    const finding: Finding = createFinding({
      id: "needs-review:src/server.ts:10",
      title: "Server-side request uses a variable URL",
      severity: "medium",
      confidence: "low",
      status: "needs_review",
      category: "ssrf",
      cwe: ["CWE-918"],
      owasp: ["A10:2021-Server-Side Request Forgery"],
      location: { file: "src/server.ts", startLine: 10, endLine: 10 },
      evidence: { snippet: "fetch(url)", reasoning: "The URL source is not clear from this file." },
      exploitScenario: "If url is attacker-controlled it may reach internal services.",
      recommendation: "Validate allowed hosts before sending server-side requests.",
      fixConfidence: "medium"
    });

    expect(finding.status).toBe("needs_review");
  });
});
