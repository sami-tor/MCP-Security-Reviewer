import { mkdir, mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { runSecurityReview } from "../../src/engine/reviewEngine.js";

async function makeReviewRepo(): Promise<string> {
  const repo = await mkdtemp(path.join(tmpdir(), "securemcp-review-"));
  await mkdir(path.join(repo, "src"), { recursive: true });
  await writeFile(path.join(repo, "src", "run.ts"), "import { exec } from 'node:child_process'; exec(`git ${branch}`);", "utf8");
  await writeFile(path.join(repo, ".env"), "ANTHROPIC_API_KEY=sk-ant-1234567890abcdefghijkl\n", "utf8");
  return repo;
}

describe("review engine", () => {
  it("runs file and repo scanners and returns ranked findings", async () => {
    const repoPath = await makeReviewRepo();
    const result = await runSecurityReview({ repoPath, mode: "local" });

    expect(result.schemaVersion).toBe("1.0.0");
    expect(result.mode).toBe("local");
    expect(result.findings.length).toBeGreaterThanOrEqual(2);
    expect(result.summary.totalFindings).toBe(result.findings.length);
    expect(result.findings[0]?.severity).toBe("high");
    expect(result.scanners).toContain("js-ts-ast");
    expect(result.scanners).toContain("secret-scanner");
    expect(result.scanners).toContain("supply-chain-scanner");
    expect(result.scanners).toContain("config-scanner");
    expect(result.scanners).toContain("generic-security-scanner");
    expect(result.posture.score).toBeLessThan(100);
    expect(result.summary.suppressed).toBe(0);
  });

  it("filters findings by category and minimum severity", async () => {
    const repoPath = await makeReviewRepo();
    const result = await runSecurityReview({ repoPath, categories: ["command_injection"], minSeverity: "high" });

    expect(result.findings.length).toBeGreaterThanOrEqual(1);
    expect(result.findings.every((finding) => finding.category === "command_injection")).toBe(true);
  });

  it("returns an AI warning when local_plus_ai is requested without explicit opt-in", async () => {
    const repoPath = await makeReviewRepo();
    const result = await runSecurityReview({ repoPath, mode: "local_plus_ai" });

    expect(result.warnings?.[0]).toContain("AI enhancement skipped");
  });

  it("supports focused target files", async () => {
    const repoPath = await makeReviewRepo();
    const result = await runSecurityReview({ repoPath, targetFiles: ["src/run.ts"], mode: "local" });

    expect(result.findings.every((finding) => finding.location.file === "src/run.ts")).toBe(true);
  });

  it("suppresses baseline findings without hiding the count", async () => {
    const repoPath = await makeReviewRepo();
    const initial = await runSecurityReview({ repoPath, categories: ["command_injection"] });
    await writeFile(path.join(repoPath, "securemcp.baseline.json"), JSON.stringify({ suppressions: [{ id: initial.findings[0]?.id, reason: "accepted risk" }] }), "utf8");
    const result = await runSecurityReview({ repoPath, categories: ["command_injection"] });

    expect(result.findings).toHaveLength(0);
    expect(result.suppressedFindings).toHaveLength(1);
    expect(result.summary.suppressed).toBe(1);
  });
});
