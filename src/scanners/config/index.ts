import { readFile } from "node:fs/promises";
import path from "node:path";
import { createFinding, type Confidence, type Finding, type FindingStatus, type Severity } from "../../core/finding.js";
import { maskKnownSecretsInText } from "../../core/masking.js";
import type { RepoScanner } from "../types.js";

function lineOf(content: string, pattern: RegExp): { line: number; text: string } | undefined {
  const lines = content.split("\n");
  const index = lines.findIndex((line) => pattern.test(line));
  if (index === -1) return undefined;
  return { line: index + 1, text: lines[index] ?? "" };
}

function relative(repoRoot: string, filePath: string): string {
  return path.relative(repoRoot, filePath).replaceAll(path.sep, "/");
}

function configFinding(input: {
  repoRoot: string;
  filePath: string;
  line: number;
  idPart: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  status: FindingStatus;
  snippet: string;
  reasoning: string;
  recommendation: string;
}): Finding {
  const file = relative(input.repoRoot, input.filePath);
  return createFinding({
    id: `config:${file}:${input.line}:${input.idPart}`,
    title: input.title,
    severity: input.severity,
    confidence: input.confidence,
    status: input.status,
    category: "security_misconfiguration",
    cwe: ["CWE-16"],
    owasp: ["A05:2021-Security Misconfiguration"],
    location: { file, startLine: input.line, endLine: input.line },
    evidence: {
      snippet: input.snippet,
      reasoning: input.reasoning
    },
    exploitScenario: "A risky project configuration can expose secrets, expand CI privileges, or weaken deployment isolation.",
    recommendation: input.recommendation,
    fixConfidence: input.confidence,
    metadata: { scanner: "config-scanner", ruleId: input.idPart, tags: ["config"] }
  });
}

function isGithubWorkflow(filePath: string): boolean {
  return filePath.replaceAll(path.sep, "/").includes(".github/workflows/") && /\.ya?ml$/i.test(filePath);
}

function isDockerfile(filePath: string): boolean {
  return path.basename(filePath).toLowerCase() === "dockerfile";
}

function isEnvFile(filePath: string): boolean {
  return path.basename(filePath).startsWith(".env");
}

export const configScanner: RepoScanner = {
  name: "config-scanner",
  async scanRepo(input) {
    const findings: Finding[] = [];

    for (const filePath of input.files) {
      const content = await readFile(filePath, "utf8");

      if (isGithubWorkflow(filePath)) {
        const writeAll = lineOf(content, /^\s*permissions:\s*write-all\s*$/i);
        if (writeAll) {
          findings.push(configFinding({
            repoRoot: input.repoRoot,
            filePath,
            line: writeAll.line,
            idPart: "github-write-all",
            title: "GitHub Actions workflow grants write-all permissions",
            severity: "high",
            confidence: "high",
            status: "confirmed",
            snippet: writeAll.text,
            reasoning: "The workflow grants broad write permissions to the GitHub token.",
            recommendation: "Set the minimum required permissions explicitly for each workflow or job."
          }));
        }

        const unpinnedAction = lineOf(content, /uses:\s*[^\s#]+@(?![a-f0-9]{40}\b)[^\s#]+/i);
        if (unpinnedAction) {
          findings.push(configFinding({
            repoRoot: input.repoRoot,
            filePath,
            line: unpinnedAction.line,
            idPart: "github-unpinned-action",
            title: "GitHub Actions workflow uses an unpinned action",
            severity: "medium",
            confidence: "medium",
            status: "needs_review",
            snippet: unpinnedAction.text,
            reasoning: "The workflow references an action by a mutable tag or branch instead of a commit SHA.",
            recommendation: "Pin third-party actions to reviewed commit SHAs."
          }));
        }
      }

      if (isDockerfile(filePath)) {
        const remoteScript = lineOf(content, /\b(curl|wget)\b.*\b(sh|bash)\b/i);
        if (remoteScript) {
          findings.push(configFinding({
            repoRoot: input.repoRoot,
            filePath,
            line: remoteScript.line,
            idPart: "docker-remote-script",
            title: "Dockerfile executes remote script during build",
            severity: "high",
            confidence: "high",
            status: "confirmed",
            snippet: remoteScript.text,
            reasoning: "The Docker build downloads and executes remote content through a shell.",
            recommendation: "Use pinned packages or verified checksums instead of piping remote scripts into shells."
          }));
        }

        if (!/^\s*USER\s+[^\s#]+/im.test(content)) {
          findings.push(configFinding({
            repoRoot: input.repoRoot,
            filePath,
            line: 1,
            idPart: "docker-root-user",
            title: "Dockerfile does not set a non-root user",
            severity: "medium",
            confidence: "medium",
            status: "needs_review",
            snippet: "No USER instruction found",
            reasoning: "Containers run as root by default when no USER instruction is present.",
            recommendation: "Create and switch to a non-root user for runtime stages."
          }));
        }
      }

      if (isEnvFile(filePath)) {
        const publicSecret = lineOf(content, /^\s*(NEXT_PUBLIC|VITE)_[A-Z0-9_]*(SECRET|TOKEN|KEY|PASSWORD)[A-Z0-9_]*\s*=/i);
        if (publicSecret) {
          const secretValue = publicSecret.text.split("=").slice(1).join("=").trim();
          findings.push(configFinding({
            repoRoot: input.repoRoot,
            filePath,
            line: publicSecret.line,
            idPart: "public-secret-env",
            title: "Public environment variable appears to contain a secret",
            severity: "high",
            confidence: "high",
            status: "confirmed",
            snippet: maskKnownSecretsInText(publicSecret.text, [secretValue]),
            reasoning: "Public frontend environment variable prefixes expose values to browser bundles.",
            recommendation: "Remove secrets from public environment variables and rotate any exposed value."
          }));
        }
      }
    }

    return findings;
  }
};
