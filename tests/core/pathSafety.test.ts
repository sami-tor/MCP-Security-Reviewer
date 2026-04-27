import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { assertInsideRepo, resolveRepoPath } from "../../src/core/pathSafety.js";

describe("path safety", () => {
  it("resolves an existing repository path", async () => {
    const repo = await mkdtemp(path.join(tmpdir(), "securemcp-repo-"));
    const resolved = await resolveRepoPath(repo);
    expect(resolved).toBe(path.resolve(repo));
  });

  it("rejects a missing repository path", async () => {
    await expect(resolveRepoPath(path.join(tmpdir(), "securemcp-missing-repo"))).rejects.toThrow("Repository path does not exist");
  });

  it("allows files inside the repository", async () => {
    const repo = await mkdtemp(path.join(tmpdir(), "securemcp-repo-"));
    const file = path.join(repo, "src", "index.ts");
    const safe = assertInsideRepo(repo, file);
    expect(safe).toBe(path.resolve(file));
  });

  it("rejects files outside the repository", async () => {
    const repo = await mkdtemp(path.join(tmpdir(), "securemcp-repo-"));
    const outside = path.join(tmpdir(), "outside.ts");
    await writeFile(outside, "export {};", "utf8");
    expect(() => assertInsideRepo(repo, outside)).toThrow("Path escapes repository");
  });
});
