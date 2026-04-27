import { mkdir, mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { secretScanner } from "../../src/scanners/secrets/index.js";

async function makeSecretRepo(): Promise<string> {
  const repo = await mkdtemp(path.join(tmpdir(), "securemcp-secrets-"));
  await mkdir(path.join(repo, "src"), { recursive: true });
  await writeFile(path.join(repo, ".env"), "OPENAI_API_KEY=sk-proj-1234567890abcdefghijkl\n", "utf8");
  await writeFile(path.join(repo, "src", "safe.ts"), "export const value = 'not-a-secret';\n", "utf8");
  return repo;
}

describe("secret scanner", () => {
  it("detects and masks API keys", async () => {
    const repoRoot = await makeSecretRepo();
    const files = [path.join(repoRoot, ".env"), path.join(repoRoot, "src", "safe.ts")];
    const findings = await secretScanner.scanRepo({ repoRoot, files });

    expect(findings).toHaveLength(1);
    expect(findings[0]?.category).toBe("secret_exposure");
    expect(findings[0]?.evidence.snippet).toContain("[REDACTED]");
    expect(findings[0]?.evidence.snippet).not.toContain("1234567890abcdefghijkl");
  });
});
