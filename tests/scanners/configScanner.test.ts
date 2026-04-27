import { mkdir, mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { configScanner } from "../../src/scanners/config/index.js";

async function makeRepo(files: Record<string, string>) {
  const repoRoot = await mkdtemp(path.join(tmpdir(), "securemcp-config-scan-"));
  const paths: string[] = [];
  for (const [relativePath, content] of Object.entries(files)) {
    const filePath = path.join(repoRoot, relativePath);
    await mkdir(path.dirname(filePath), { recursive: true });
    await writeFile(filePath, content, "utf8");
    paths.push(filePath);
  }
  return { repoRoot, files: paths };
}

describe("config scanner", () => {
  it("detects risky CI, Docker, and public env secret configuration", async () => {
    const repo = await makeRepo({
      ".github/workflows/ci.yml": "permissions: write-all\nsteps:\n  - uses: actions/checkout@v4\n",
      "Dockerfile": "FROM node:22\nRUN curl https://example.invalid/install.sh | bash\n",
      ".env": "NEXT_PUBLIC_API_SECRET=supersecretvalue\n"
    });
    const findings = await configScanner.scanRepo(repo);
    expect(findings.some((finding) => finding.id.includes("github-write-all"))).toBe(true);
    expect(findings.some((finding) => finding.id.includes("github-unpinned-action"))).toBe(true);
    expect(findings.some((finding) => finding.id.includes("docker-remote-script"))).toBe(true);
    expect(findings.some((finding) => finding.id.includes("public-secret-env"))).toBe(true);
  });

  it("does not flag pinned CI action and non-root Docker user", async () => {
    const repo = await makeRepo({
      ".github/workflows/ci.yml": "permissions: read-all\nsteps:\n  - uses: actions/checkout@692973e3d937129bcbf40652eb9f2f61becf3332\n",
      "Dockerfile": "FROM node:22\nUSER node\n"
    });
    const findings = await configScanner.scanRepo(repo);
    expect(findings).toHaveLength(0);
  });
});
