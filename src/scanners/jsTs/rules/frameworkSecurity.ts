import ts from "typescript";
import { createFinding, type Finding } from "../../../core/finding.js";
import type { ScanFileInput } from "../../types.js";
import { relativeFile } from "../dataFlow.js";
import { lineRangeForNode, parseSourceFile, snippetForNode, walkAst } from "../parser.js";

function objectPropertyText(objectLiteral: ts.ObjectLiteralExpression, propertyName: string): string | undefined {
  for (const property of objectLiteral.properties) {
    if (!ts.isPropertyAssignment(property)) continue;
    const name = property.name;
    const matches = (ts.isIdentifier(name) || ts.isStringLiteral(name)) && name.text === propertyName;
    if (matches) return property.initializer.getText();
  }
  return undefined;
}

function isCorsWildcardWithCredentials(node: ts.CallExpression): boolean {
  const expression = node.expression.getText();
  if (!/\bcors$|\.cors$/.test(expression)) return false;
  const firstArg = node.arguments[0];
  if (!firstArg || !ts.isObjectLiteralExpression(firstArg)) return false;
  return objectPropertyText(firstArg, "origin") === '"*"' && objectPropertyText(firstArg, "credentials") === "true";
}

function isHelmetWeakened(node: ts.CallExpression): boolean {
  const expression = node.expression.getText();
  if (!/\bhelmet$|\.helmet$/.test(expression)) return false;
  const firstArg = node.arguments[0];
  if (!firstArg || !ts.isObjectLiteralExpression(firstArg)) return false;
  return objectPropertyText(firstArg, "contentSecurityPolicy") === "false";
}

function isSensitiveRouteWithoutAuth(sourceFile: ts.SourceFile, node: ts.CallExpression): boolean {
  if (!ts.isPropertyAccessExpression(node.expression)) return false;
  const method = node.expression.name.text.toLowerCase();
  if (!["post", "put", "patch", "delete"].includes(method)) return false;
  const text = node.getText(sourceFile);
  if (/auth|authorize|permission|requireUser|requireAdmin|isAuthenticated/i.test(text)) return false;
  return /\.(delete|deleteOne|deleteMany|update|updateOne|updateMany|save|create)\s*\(/.test(text);
}

export function scanFrameworkSecurity(input: ScanFileInput): Finding[] {
  const sourceFile = parseSourceFile(input.filePath, input.content);
  const findings: Finding[] = [];
  const file = relativeFile(input.repoRoot, input.filePath);

  walkAst(sourceFile, (node) => {
    if (!ts.isCallExpression(node)) return;
    const range = lineRangeForNode(sourceFile, node);

    if (isCorsWildcardWithCredentials(node)) {
      findings.push(createFinding({
        id: `framework-cors:${file}:${range.startLine}`,
        title: "CORS allows credentials from any origin",
        severity: "high",
        confidence: "high",
        status: "confirmed",
        category: "cors_misconfiguration",
        cwe: ["CWE-942"],
        owasp: ["A05:2021-Security Misconfiguration"],
        location: { file, startLine: range.startLine, endLine: range.endLine },
        evidence: { snippet: snippetForNode(sourceFile, node), reasoning: "CORS is configured with origin '*' and credentials true." },
        exploitScenario: "A malicious site could make credentialed browser requests if the runtime reflects or accepts broad origins.",
        recommendation: "Use an explicit origin allowlist when credentials are enabled.",
        fixConfidence: "high",
        metadata: { scanner: "js-ts-ast", ruleId: "framework-cors-credentials-wildcard", tags: ["framework", "cors"] }
      }));
      return;
    }

    if (isHelmetWeakened(node)) {
      findings.push(createFinding({
        id: `framework-helmet:${file}:${range.startLine}`,
        title: "Helmet content security policy disabled",
        severity: "medium",
        confidence: "high",
        status: "confirmed",
        category: "security_misconfiguration",
        cwe: ["CWE-1021"],
        owasp: ["A05:2021-Security Misconfiguration"],
        location: { file, startLine: range.startLine, endLine: range.endLine },
        evidence: { snippet: snippetForNode(sourceFile, node), reasoning: "Helmet is configured with contentSecurityPolicy disabled." },
        exploitScenario: "Disabling CSP can increase the impact of XSS or unsafe third-party script injection.",
        recommendation: "Enable CSP with a policy tailored to the application instead of disabling it globally.",
        fixConfidence: "medium",
        metadata: { scanner: "js-ts-ast", ruleId: "framework-helmet-csp-disabled", tags: ["framework", "headers"] }
      }));
      return;
    }

    if (isSensitiveRouteWithoutAuth(sourceFile, node)) {
      findings.push(createFinding({
        id: `framework-auth-gap:${file}:${range.startLine}`,
        title: "Sensitive route may be missing authorization check",
        severity: "medium",
        confidence: "low",
        status: "needs_review",
        category: "authorization_gap",
        cwe: ["CWE-862"],
        owasp: ["A01:2021-Broken Access Control"],
        location: { file, startLine: range.startLine, endLine: range.endLine },
        evidence: { snippet: snippetForNode(sourceFile, node), reasoning: "A mutating route appears to perform destructive data operations without an obvious auth or authorization check nearby." },
        exploitScenario: "If this route is reachable by unauthenticated or unauthorized users, they may modify or delete protected data.",
        recommendation: "Require authentication and an explicit authorization check before sensitive data mutations.",
        fixConfidence: "low",
        metadata: { scanner: "js-ts-ast", ruleId: "framework-sensitive-route-auth-gap", tags: ["framework", "authorization"] }
      }));
    }
  });

  return findings;
}
