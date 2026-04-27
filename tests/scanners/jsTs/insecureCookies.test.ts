import path from "node:path";
import { describe, expect, it } from "vitest";
import { scanInsecureCookies } from "../../../src/scanners/jsTs/rules/insecureCookies.js";

const repoRoot = path.resolve("/repo");

describe("insecure cookie rule", () => {
  it("flags cookie options missing httpOnly and secure", () => {
    const findings = scanInsecureCookies({
      repoRoot,
      filePath: path.join(repoRoot, "src", "session.ts"),
      content: "res.cookie('session', token, { sameSite: 'lax' });"
    });

    expect(findings).toHaveLength(1);
    expect(findings[0]?.category).toBe("insecure_session_cookie");
    expect(findings[0]?.status).toBe("confirmed");
  });

  it("does not flag cookie options with secure flags", () => {
    const findings = scanInsecureCookies({
      repoRoot,
      filePath: path.join(repoRoot, "src", "session.ts"),
      content: "res.cookie('session', token, { httpOnly: true, secure: true, sameSite: 'lax' });"
    });

    expect(findings).toHaveLength(0);
  });
});
