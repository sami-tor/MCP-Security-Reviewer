import { describe, expect, it } from "vitest";
import { jsTsScanner } from "../../../src/scanners/jsTs/index.js";

function scan(content: string) {
  return jsTsScanner.scanFile({ repoRoot: "/repo", filePath: "/repo/src/app.ts", content });
}

describe("deep JS/TS security rules", () => {
  it("detects request-controlled SQL query construction", () => {
    const findings = scan("const id = req.query.id; db.query(`select * from users where id = ${id}`);");
    expect(findings.some((finding) => finding.category === "sql_injection" && finding.evidence.trace)).toBe(true);
  });

  it("does not flag parameterized SQL queries", () => {
    const findings = scan("const id = req.query.id; db.query('select * from users where id = $1', [id]);");
    expect(findings.some((finding) => finding.category === "sql_injection")).toBe(false);
  });

  it("detects direct request body NoSQL filters", () => {
    const findings = scan("User.findOne(req.body);");
    expect(findings.some((finding) => finding.category === "nosql_injection")).toBe(true);
  });

  it("detects request-controlled filesystem paths", () => {
    const findings = scan("const name = req.query.name; readFile(path.join(uploadDir, name));");
    expect(findings.some((finding) => finding.category === "path_traversal")).toBe(true);
  });

  it("detects request-controlled server-side URLs", () => {
    const findings = scan("const url = req.query.url; fetch(url);");
    expect(findings.some((finding) => finding.category === "ssrf")).toBe(true);
  });

  it("detects request-controlled redirects", () => {
    const findings = scan("const next = req.query.next; res.redirect(next);");
    expect(findings.some((finding) => finding.category === "unsafe_redirect")).toBe(true);
  });

  it("detects security-sensitive Math.random usage", () => {
    const findings = scan("const resetToken = Math.random().toString(36);");
    expect(findings.some((finding) => finding.category === "weak_crypto")).toBe(true);
  });
});
