import ts from "typescript";
import { createFinding, type Finding } from "../../../core/finding.js";
import type { ScanFileInput } from "../../types.js";
import { isSecuritySensitiveName, relativeFile } from "../dataFlow.js";
import { lineRangeForNode, parseSourceFile, snippetForNode, walkAst } from "../parser.js";

function callName(node: ts.CallExpression): string {
  if (ts.isIdentifier(node.expression)) return node.expression.text;
  if (ts.isPropertyAccessExpression(node.expression)) return node.expression.getText();
  return "";
}

function parentText(sourceFile: ts.SourceFile, node: ts.Node): string {
  let current: ts.Node | undefined = node;
  while (current && !ts.isVariableDeclaration(current) && !ts.isExpressionStatement(current) && !ts.isReturnStatement(current)) {
    current = current.parent;
  }
  return current?.getText(sourceFile) ?? node.parent?.getText(sourceFile) ?? node.getText(sourceFile);
}

function stringArg(node: ts.CallExpression, index: number): string | undefined {
  const arg = node.arguments[index];
  return arg && ts.isStringLiteral(arg) ? arg.text.toLowerCase() : undefined;
}

export function scanWeakCrypto(input: ScanFileInput): Finding[] {
  const sourceFile = parseSourceFile(input.filePath, input.content);
  const findings: Finding[] = [];
  const file = relativeFile(input.repoRoot, input.filePath);

  walkAst(sourceFile, (node) => {
    if (ts.isCallExpression(node) && callName(node) === "Math.random" && isSecuritySensitiveName(parentText(sourceFile, node))) {
      const range = lineRangeForNode(sourceFile, node);
      findings.push(createFinding({
        id: `weak-random:${file}:${range.startLine}`,
        title: "Math.random used for security-sensitive value",
        severity: "high",
        confidence: "medium",
        status: "needs_review",
        category: "weak_crypto",
        cwe: ["CWE-338"],
        owasp: ["A02:2021-Cryptographic Failures"],
        location: { file, startLine: range.startLine, endLine: range.endLine },
        evidence: {
          snippet: snippetForNode(sourceFile, node),
          reasoning: "Math.random is predictable and should not be used for tokens, secrets, passwords, session IDs, or reset codes."
        },
        exploitScenario: "An attacker may predict generated values and bypass authentication or account recovery controls.",
        recommendation: "Use crypto.randomBytes, crypto.randomUUID, or Web Crypto APIs for security-sensitive randomness.",
        fixConfidence: "high",
        metadata: { scanner: "js-ts-ast", ruleId: "weak-random", tags: ["crypto"] }
      }));
      return;
    }

    if (ts.isCallExpression(node) && /createHash$/.test(callName(node))) {
      const algorithm = stringArg(node, 0);
      if (!algorithm || !["md5", "sha1"].includes(algorithm)) return;
      const surrounding = parentText(sourceFile, node);
      const sensitive = isSecuritySensitiveName(surrounding);
      const range = lineRangeForNode(sourceFile, node);
      findings.push(createFinding({
        id: `weak-hash:${file}:${range.startLine}`,
        title: "Weak hash algorithm used in security-sensitive code",
        severity: sensitive ? "high" : "medium",
        confidence: sensitive ? "high" : "low",
        status: sensitive ? "confirmed" : "needs_review",
        category: "weak_crypto",
        cwe: ["CWE-327"],
        owasp: ["A02:2021-Cryptographic Failures"],
        location: { file, startLine: range.startLine, endLine: range.endLine },
        evidence: {
          snippet: snippetForNode(sourceFile, node),
          reasoning: `${algorithm.toUpperCase()} is considered weak for security-sensitive hashing.`
        },
        exploitScenario: "Weak hashes can enable collision or brute-force attacks when used for authentication, signing, or integrity decisions.",
        recommendation: "Use modern password hashing for passwords, or SHA-256/HMAC with proper key management for integrity checks.",
        fixConfidence: "medium",
        metadata: { scanner: "js-ts-ast", ruleId: "weak-hash", tags: ["crypto"] }
      }));
      return;
    }

    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && isSecuritySensitiveName(node.name.text) && node.initializer && ts.isStringLiteral(node.initializer) && node.initializer.text.length >= 12) {
      const range = lineRangeForNode(sourceFile, node);
      findings.push(createFinding({
        id: `hardcoded-crypto-secret:${file}:${range.startLine}`,
        title: "Hardcoded security secret in source",
        severity: "high",
        confidence: "medium",
        status: "needs_review",
        category: "hardcoded_secret",
        cwe: ["CWE-798"],
        owasp: ["A02:2021-Cryptographic Failures"],
        location: { file, startLine: range.startLine, endLine: range.endLine },
        evidence: {
          snippet: snippetForNode(sourceFile, node).replace(node.initializer.text, "[REDACTED]"),
          reasoning: "A security-sensitive variable is initialized with a hardcoded string literal."
        },
        exploitScenario: "A committed signing or encryption secret can be reused by attackers with repository access.",
        recommendation: "Move secrets to a secret manager or environment variable and rotate any value that has been committed.",
        fixConfidence: "medium",
        metadata: { scanner: "js-ts-ast", ruleId: "hardcoded-crypto-secret", tags: ["crypto", "secret"] }
      }));
    }
  });

  return findings;
}
