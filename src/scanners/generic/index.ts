import path from "node:path";
import { createFinding, type Confidence, type Finding, type FindingStatus, type Severity } from "../../core/finding.js";
import type { FileScanner, ScanFileInput } from "../types.js";

interface GenericRule {
  id: string;
  title: string;
  category: string;
  pattern: RegExp;
  severity: Severity;
  confidence: Confidence;
  status: FindingStatus;
  cwe: string[];
  owasp: string[];
  reasoning: string;
  recommendation: string;
}

const supportedExtensions = new Set([".py", ".go", ".java", ".php", ".rb", ".sh", ".bash", ".zsh"]);

const rules: GenericRule[] = [
  {
    id: "python-subprocess-shell",
    title: "Python subprocess uses shell=True",
    category: "command_injection",
    pattern: /subprocess\.[A-Za-z_]+\([\s\S]{0,160}shell\s*=\s*True/g,
    severity: "high",
    confidence: "high",
    status: "confirmed",
    cwe: ["CWE-78"],
    owasp: ["A03:2021-Injection"],
    reasoning: "Python subprocess is configured with shell=True, which routes commands through a shell.",
    recommendation: "Pass an argument array with shell disabled and validate allowed commands."
  },
  {
    id: "php-shell-exec",
    title: "PHP shell execution primitive used",
    category: "command_injection",
    pattern: /\b(system|exec|shell_exec|passthru)\s*\(/g,
    severity: "high",
    confidence: "medium",
    status: "needs_review",
    cwe: ["CWE-78"],
    owasp: ["A03:2021-Injection"],
    reasoning: "PHP code invokes a shell execution primitive.",
    recommendation: "Avoid shell execution or use fixed commands with strict allowlisted arguments."
  },
  {
    id: "go-shell-command",
    title: "Go command execution uses shell interpreter",
    category: "command_injection",
    pattern: /exec\.Command\(\s*["'](?:sh|bash)["']\s*,\s*["']-c["']/g,
    severity: "high",
    confidence: "high",
    status: "confirmed",
    cwe: ["CWE-78"],
    owasp: ["A03:2021-Injection"],
    reasoning: "Go command execution invokes a shell interpreter with -c.",
    recommendation: "Execute a fixed binary directly and pass arguments as separate values."
  },
  {
    id: "unsafe-deserialization",
    title: "Unsafe deserialization primitive used",
    category: "unsafe_deserialization",
    pattern: /\b(pickle\.loads|yaml\.load|ObjectInputStream|unserialize)\s*\(/g,
    severity: "high",
    confidence: "medium",
    status: "needs_review",
    cwe: ["CWE-502"],
    owasp: ["A08:2021-Software and Data Integrity Failures"],
    reasoning: "The code uses a deserialization primitive that can be unsafe with untrusted input.",
    recommendation: "Use safe parsers and never deserialize attacker-controlled data with object-capable formats."
  },
  {
    id: "debug-enabled",
    title: "Debug mode appears enabled",
    category: "debug_exposure",
    pattern: /\b(DEBUG\s*=\s*True|app\.run\([\s\S]{0,120}debug\s*=\s*True)/g,
    severity: "medium",
    confidence: "high",
    status: "confirmed",
    cwe: ["CWE-489"],
    owasp: ["A05:2021-Security Misconfiguration"],
    reasoning: "Debug mode is enabled in application code or configuration.",
    recommendation: "Disable debug mode outside local development and ensure production config overrides it."
  },
  {
    id: "tls-verification-disabled",
    title: "TLS certificate verification disabled",
    category: "tls_verification_disabled",
    pattern: /\b(verify\s*=\s*False|InsecureSkipVerify\s*:\s*true)\b/g,
    severity: "high",
    confidence: "high",
    status: "confirmed",
    cwe: ["CWE-295"],
    owasp: ["A02:2021-Cryptographic Failures"],
    reasoning: "TLS certificate verification is disabled.",
    recommendation: "Keep certificate verification enabled and configure trusted CAs explicitly when needed."
  }
];

function lineForIndex(content: string, index: number): number {
  return content.slice(0, index).split("\n").length;
}

function snippetAt(content: string, line: number): string {
  return (content.split("\n")[line - 1] ?? "").trim().slice(0, 240);
}

export const genericScanner: FileScanner = {
  name: "generic-security-scanner",
  canScan(filePath: string): boolean {
    return supportedExtensions.has(path.extname(filePath).toLowerCase());
  },
  scanFile(input: ScanFileInput): Finding[] {
    const findings: Finding[] = [];
    const relativeFile = path.relative(input.repoRoot, input.filePath).replaceAll(path.sep, "/");

    for (const rule of rules) {
      rule.pattern.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = rule.pattern.exec(input.content)) !== null) {
        const line = lineForIndex(input.content, match.index);
        findings.push(createFinding({
          id: `generic:${rule.id}:${relativeFile}:${line}`,
          title: rule.title,
          severity: rule.severity,
          confidence: rule.confidence,
          status: rule.status,
          category: rule.category,
          cwe: rule.cwe,
          owasp: rule.owasp,
          location: { file: relativeFile, startLine: line, endLine: line },
          evidence: {
            snippet: snippetAt(input.content, line),
            reasoning: rule.reasoning
          },
          exploitScenario: "If attacker-controlled input reaches this primitive or setting, it can create a security vulnerability in the application runtime.",
          recommendation: rule.recommendation,
          fixConfidence: rule.confidence,
          metadata: { scanner: "generic-security-scanner", ruleId: rule.id, tags: ["generic", "multi-language"] }
        }));
      }
    }

    return findings;
  }
};
