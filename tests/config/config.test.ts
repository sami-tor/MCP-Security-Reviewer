import { mkdir, mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { loadSecurityReviewConfig } from "../../src/config/config.js";

async function makeRepo(): Promise<string> {
  const repo = await mkdtemp(path.join(tmpdir(), "securemcp-config-"));
  await mkdir(path.join(repo, "src"), { recursive: true });
  return repo;
}

describe("security review config", () => {
  it("returns defaults when no config exists", async () => {
    const repoRoot = await makeRepo();
    const config = await loadSecurityReviewConfig({ repoRoot });
    expect(config.mode).toBe("local");
    expect(config.scanners.supplyChain).toBe(true);
    expect(config.ai.enabled).toBe(false);
  });

  it("loads scanner and severity overrides", async () => {
    const repoRoot = await makeRepo();
    await writeFile(path.join(repoRoot, "securemcp.config.json"), JSON.stringify({ minSeverity: "medium", scanners: { config: false }, ai: { enabled: true, provider: "anthropic" } }), "utf8");
    const config = await loadSecurityReviewConfig({ repoRoot });
    expect(config.minSeverity).toBe("medium");
    expect(config.scanners.config).toBe(false);
    expect(config.scanners.jsTs).toBe(true);
    expect(config.ai.provider).toBe("anthropic");
  });

  it("rejects config paths outside the repository", async () => {
    const repoRoot = await makeRepo();
    await expect(loadSecurityReviewConfig({ repoRoot, configPath: "../securemcp.config.json" })).rejects.toThrow("Path escapes repository");
  });
});
