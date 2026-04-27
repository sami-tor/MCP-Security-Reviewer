import { mkdir, mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { discoverTargetFiles } from "../../src/core/fileDiscovery.js";

async function makeRepo(): Promise<string> {
  const repo = await mkdtemp(path.join(tmpdir(), "securemcp-files-"));
  await mkdir(path.join(repo, "src"), { recursive: true });
  await mkdir(path.join(repo, "node_modules", "pkg"), { recursive: true });
  await writeFile(path.join(repo, "src", "app.ts"), "export const app = true;", "utf8");
  await writeFile(path.join(repo, "src", "view.tsx"), "export const View = () => null;", "utf8");
  await writeFile(path.join(repo, "README.md"), "# Test", "utf8");
  await writeFile(path.join(repo, "node_modules", "pkg", "index.js"), "module.exports = {};", "utf8");
  return repo;
}

describe("file discovery", () => {
  it("discovers default reviewable files and excludes generated folders", async () => {
    const repo = await makeRepo();
    const files = await discoverTargetFiles({ repoPath: repo });
    const relative = files.map((file) => path.relative(repo, file).replaceAll(path.sep, "/"));

    expect(relative).toContain("src/app.ts");
    expect(relative).toContain("src/view.tsx");
    expect(relative).toContain("README.md");
    expect(relative).not.toContain("node_modules/pkg/index.js");
  });

  it("respects explicit target files", async () => {
    const repo = await makeRepo();
    const files = await discoverTargetFiles({ repoPath: repo, targetFiles: ["src/app.ts"] });
    expect(files).toEqual([path.join(repo, "src", "app.ts")]);
  });
});
