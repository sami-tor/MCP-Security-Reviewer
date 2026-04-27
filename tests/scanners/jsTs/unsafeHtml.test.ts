import path from "node:path";
import { describe, expect, it } from "vitest";
import { scanUnsafeHtml } from "../../../src/scanners/jsTs/rules/unsafeHtml.js";

const repoRoot = path.resolve("/repo");

describe("unsafe HTML rule", () => {
  it("flags innerHTML assignment", () => {
    const findings = scanUnsafeHtml({
      repoRoot,
      filePath: path.join(repoRoot, "src", "dom.ts"),
      content: "element.innerHTML = userInput;"
    });

    expect(findings).toHaveLength(1);
    expect(findings[0]?.category).toBe("xss");
    expect(findings[0]?.severity).toBe("high");
  });

  it("flags React dangerouslySetInnerHTML", () => {
    const findings = scanUnsafeHtml({
      repoRoot,
      filePath: path.join(repoRoot, "src", "view.tsx"),
      content: "export const View = ({ html }) => <div dangerouslySetInnerHTML={{ __html: html }} />;"
    });

    expect(findings).toHaveLength(1);
    expect(findings[0]?.title).toContain("Unsafe HTML injection");
  });

  it("does not flag textContent assignment", () => {
    const findings = scanUnsafeHtml({
      repoRoot,
      filePath: path.join(repoRoot, "src", "safe.ts"),
      content: "element.textContent = userInput;"
    });

    expect(findings).toHaveLength(0);
  });
});
