import { mkdir, mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { handleExplainFinding, handleGenerateBaseline, handleHealthCheck, handleListRules, handleReviewFile, handleSecurityPosture, handleSecurityReview, handleSuggestFix } from "../../src/mcp/tools.js";

async function makeMcpRepo(): Promise<string> {
  const repo = await mkdtemp(path.join(tmpdir(), "securemcp-mcp-"));
  await mkdir(path.join(repo, "src"), { recursive: true });
  await writeFile(path.join(repo, "src", "run.ts"), "eval(userInput);", "utf8");
  return repo;
}

describe("MCP tool handlers", () => {
  it("returns health check metadata", async () => {
    const result = await handleHealthCheck();
    expect(result.serverName).toBe("mcp-security-reviewer");
    expect(result.privacy.defaultMode).toBe("local");
    expect(result.scanners).toContain("js-ts-ast");
    expect(result.scannerFamilies).toContain("supplyChain");
    expect(result.supportedCategories).toContain("sql_injection");
  });

  it("reviews a single file", async () => {
    const repoPath = await makeMcpRepo();
    const result = await handleReviewFile({ repoPath, filePath: "src/run.ts", outputFormat: "json" });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]?.category).toBe("dangerous_eval");
  });

  it("returns markdown and SARIF when requested", async () => {
    const repoPath = await makeMcpRepo();
    const result = await handleSecurityReview({ repoPath, targetFiles: ["src/run.ts"], outputFormat: "all" });
    expect(result.markdown).toContain("Security Review Report");
    expect(result.sarif?.version).toBe("2.1.0");
  });

  it("explains a finding from review context", async () => {
    const repoPath = await makeMcpRepo();
    const review = await handleReviewFile({ repoPath, filePath: "src/run.ts", outputFormat: "json" });
    const explanation = await handleExplainFinding({ findingId: review.findings[0]?.id, review });

    expect(explanation.findingId).toBe(review.findings[0]?.id);
    expect(explanation.explanation).toContain("executes a string as JavaScript");
    expect(explanation.whatNotToDo).toContain("Do not replace eval with Function");
  });

  it("suggests a fix without editing files", async () => {
    const repoPath = await makeMcpRepo();
    const review = await handleReviewFile({ repoPath, filePath: "src/run.ts", outputFormat: "json" });
    const fix = await handleSuggestFix({ findingId: review.findings[0]?.id, review, style: "patch_strategy" });

    expect(fix.appliesChanges).toBe(false);
    expect(fix.patchStrategy).toContain("Remove dynamic code execution");
  });

  it("lists rules and returns suggest-only baseline and posture", async () => {
    const repoPath = await makeMcpRepo();
    const rules = await handleListRules();
    const baseline = await handleGenerateBaseline({ repoPath, targetFiles: ["src/run.ts"] });
    const posture = await handleSecurityPosture({ repoPath, targetFiles: ["src/run.ts"] });

    expect(rules.rules.some((rule) => rule.ruleId === "dangerous-eval")).toBe(true);
    expect(baseline.suppressions[0]?.id).toContain("dangerous-eval");
    expect(posture.posture.score).toBeLessThan(100);
  });
});
