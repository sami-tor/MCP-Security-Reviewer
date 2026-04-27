import { describe, expect, it } from "vitest";
import { jsTsScanner } from "../../../src/scanners/jsTs/index.js";

function scan(content: string) {
  return jsTsScanner.scanFile({ repoRoot: "/repo", filePath: "/repo/src/server.ts", content });
}

describe("framework security rules", () => {
  it("detects wildcard CORS with credentials", () => {
    const findings = scan("app.use(cors({ origin: \"*\", credentials: true }));");
    expect(findings.some((finding) => finding.category === "cors_misconfiguration")).toBe(true);
  });

  it("detects disabled Helmet CSP", () => {
    const findings = scan("app.use(helmet({ contentSecurityPolicy: false }));");
    expect(findings.some((finding) => finding.id.includes("framework-helmet"))).toBe(true);
  });

  it("detects sensitive route without obvious auth", () => {
    const findings = scan("app.delete('/users/:id', async (req, res) => { await User.deleteOne({ id: req.params.id }); });");
    expect(findings.some((finding) => finding.category === "authorization_gap")).toBe(true);
  });

  it("does not flag sensitive route with auth middleware", () => {
    const findings = scan("app.delete('/users/:id', requireAdmin, async (req, res) => { await User.deleteOne({ id: req.params.id }); });");
    expect(findings.some((finding) => finding.category === "authorization_gap")).toBe(false);
  });
});
