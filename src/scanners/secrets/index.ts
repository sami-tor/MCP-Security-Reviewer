import { readFile } from "node:fs/promises";
import path from "node:path";
import { createFinding, type Finding } from "../../core/finding.js";
import { maskKnownSecretsInText } from "../../core/masking.js";
import type { RepoScanner } from "../types.js";
import { secretPatterns } from "./patterns.js";

function lineForIndex(content: string, index: number): number {
  return content.slice(0, index).split("\n").length;
}

function valueFromMatch(match: RegExpExecArray): string {
  return match[1] ?? match[0];
}

export const secretScanner: RepoScanner = {
  name: "secret-scanner",
  async scanRepo(input) {
    const findings: Finding[] = [];

    for (const filePath of input.files) {
      const content = await readFile(filePath, "utf8");
      const relativeFile = path.relative(input.repoRoot, filePath).replaceAll(path.sep, "/");

      for (const pattern of secretPatterns) {
        pattern.regex.lastIndex = 0;
        let match: RegExpExecArray | null;
        while ((match = pattern.regex.exec(content)) !== null) {
          const secretValue = valueFromMatch(match);
          const line = lineForIndex(content, match.index);
          const lineText = content.split("\n")[line - 1] ?? "";
          const maskedSnippet = maskKnownSecretsInText(lineText, [secretValue]);

          findings.push(createFinding({
            id: `secret:${relativeFile}:${line}:${pattern.name}`,
            title: `${pattern.name} exposed in repository`,
            severity: "high",
            confidence: "high",
            status: "confirmed",
            category: "secret_exposure",
            cwe: ["CWE-798"],
            owasp: ["A02:2021-Cryptographic Failures"],
            location: { file: relativeFile, startLine: line, endLine: line },
            evidence: {
              snippet: maskedSnippet,
              reasoning: `The line matches the ${pattern.name} secret pattern. The secret value is masked in this report.`
            },
            exploitScenario: "A committed credential can be used by anyone with repository access and may already be present in history.",
            recommendation: "Revoke and rotate the credential, remove it from the repository, and load it from a secret manager or environment variable.",
            fixConfidence: "high"
          }));
        }
      }
    }

    return findings;
  }
};
