import { describe, expect, it } from "vitest";
import { genericScanner } from "../../src/scanners/generic/index.js";

function scan(filePath: string, content: string) {
  return genericScanner.scanFile({ repoRoot: "/repo", filePath: `/repo/${filePath}`, content });
}

describe("generic multi-language scanner", () => {
  it("detects Python subprocess shell execution", () => {
    const findings = scan("app.py", "subprocess.run(user_cmd, shell=True)");
    expect(findings.some((finding) => finding.metadata?.ruleId === "python-subprocess-shell")).toBe(true);
  });

  it("detects unsafe deserialization", () => {
    const findings = scan("app.py", "pickle.loads(payload)");
    expect(findings.some((finding) => finding.category === "unsafe_deserialization")).toBe(true);
  });

  it("detects disabled TLS verification", () => {
    const findings = scan("client.py", "requests.get(url, verify=False)");
    expect(findings.some((finding) => finding.category === "tls_verification_disabled")).toBe(true);
  });

  it("only scans supported generic extensions", () => {
    expect(genericScanner.canScan("app.py")).toBe(true);
    expect(genericScanner.canScan("app.ts")).toBe(false);
  });
});
