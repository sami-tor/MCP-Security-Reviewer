import path from "node:path";
import { describe, expect, it } from "vitest";
import { jsTsScanner } from "../../../src/scanners/jsTs/index.js";
import { scanDangerousEval } from "../../../src/scanners/jsTs/rules/dangerousEval.js";

const repoRoot = path.resolve("/repo");

describe("dangerous eval rule", () => {
  it("flags eval calls", () => {
    const findings = scanDangerousEval({
      repoRoot,
      filePath: path.join(repoRoot, "src", "eval.ts"),
      content: "export function run(code: string) { return eval(code); }"
    });

    expect(findings).toHaveLength(1);
    expect(findings[0]?.category).toBe("dangerous_eval");
    expect(findings[0]?.severity).toBe("high");
    expect(findings[0]?.status).toBe("confirmed");
  });

  it("flags Function constructor", () => {
    const findings = scanDangerousEval({
      repoRoot,
      filePath: path.join(repoRoot, "src", "function.ts"),
      content: "const fn = new Function('value', 'return value');"
    });

    expect(findings).toHaveLength(1);
    expect(findings[0]?.evidence.snippet).toContain("new Function");
  });

  it("does not flag normal function calls", () => {
    const findings = scanDangerousEval({
      repoRoot,
      filePath: path.join(repoRoot, "src", "safe.ts"),
      content: "export function run(value: string) { return value.trim(); }"
    });

    expect(findings).toHaveLength(0);
  });

  it("aggregates JS/TS rules through the file scanner interface", () => {
    const findings = jsTsScanner.scanFile({
      repoRoot,
      filePath: path.join(repoRoot, "src", "eval.ts"),
      content: "eval(userInput);"
    });

    expect(jsTsScanner.name).toBe("js-ts-ast");
    expect(jsTsScanner.canScan("src/eval.ts")).toBe(true);
    expect(jsTsScanner.canScan("README.md")).toBe(false);
    expect(findings.map((finding) => finding.category)).toContain("dangerous_eval");
  });
});
