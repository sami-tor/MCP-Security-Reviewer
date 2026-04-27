import path from "node:path";
import { describe, expect, it } from "vitest";
import { scanCommandInjection } from "../../../src/scanners/jsTs/rules/commandInjection.js";

const repoRoot = path.resolve("/repo");

describe("command injection rule", () => {
  it("flags child_process.exec with a template string", () => {
    const findings = scanCommandInjection({
      repoRoot,
      filePath: path.join(repoRoot, "src", "run.ts"),
      content: "import { exec } from 'node:child_process'; export function run(name: string) { exec(`git ${name}`); }"
    });

    expect(findings).toHaveLength(1);
    expect(findings[0]?.category).toBe("command_injection");
    expect(findings[0]?.severity).toBe("high");
  });

  it("flags child_process.exec with string concatenation", () => {
    const findings = scanCommandInjection({
      repoRoot,
      filePath: path.join(repoRoot, "src", "run.ts"),
      content: "child_process.exec('git ' + branch);"
    });

    expect(findings).toHaveLength(1);
    expect(findings[0]?.confidence).toBe("high");
  });

  it("does not flag execFile with argument array", () => {
    const findings = scanCommandInjection({
      repoRoot,
      filePath: path.join(repoRoot, "src", "safe.ts"),
      content: "execFile('git', ['status'], callback);"
    });

    expect(findings).toHaveLength(0);
  });
});
