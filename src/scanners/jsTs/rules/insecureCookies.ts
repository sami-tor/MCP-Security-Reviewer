import path from "node:path";
import ts from "typescript";
import { createFinding, type Finding } from "../../../core/finding.js";
import type { ScanFileInput } from "../../types.js";
import { lineRangeForNode, parseSourceFile, snippetForNode, walkAst } from "../parser.js";

function isCookieCall(node: ts.CallExpression): boolean {
  return ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === "cookie";
}

function objectHasTrueProperty(objectLiteral: ts.ObjectLiteralExpression, propertyName: string): boolean {
  return objectLiteral.properties.some((property) => {
    if (!ts.isPropertyAssignment(property)) return false;
    const name = property.name;
    const matchesName = (ts.isIdentifier(name) || ts.isStringLiteral(name)) && name.text === propertyName;
    return matchesName && property.initializer.kind === ts.SyntaxKind.TrueKeyword;
  });
}

export function scanInsecureCookies(input: ScanFileInput): Finding[] {
  const sourceFile = parseSourceFile(input.filePath, input.content);
  const findings: Finding[] = [];

  walkAst(sourceFile, (node) => {
    if (!ts.isCallExpression(node) || !isCookieCall(node)) return;

    const options = node.arguments[2];
    if (!options || !ts.isObjectLiteralExpression(options)) return;

    const hasHttpOnly = objectHasTrueProperty(options, "httpOnly");
    const hasSecure = objectHasTrueProperty(options, "secure");
    if (hasHttpOnly && hasSecure) return;

    const range = lineRangeForNode(sourceFile, node);
    const relativeFile = path.relative(input.repoRoot, input.filePath).replaceAll(path.sep, "/");
    findings.push(createFinding({
      id: `insecure-cookie:${relativeFile}:${range.startLine}`,
      title: "Session cookie missing secure flags",
      severity: "medium",
      confidence: "high",
      status: "confirmed",
      category: "insecure_session_cookie",
      cwe: ["CWE-1004", "CWE-614"],
      owasp: ["A05:2021-Security Misconfiguration"],
      location: { file: relativeFile, startLine: range.startLine, endLine: range.endLine },
      evidence: {
        snippet: snippetForNode(sourceFile, node),
        reasoning: "The cookie options do not set both httpOnly and secure to true. Session cookies should block JavaScript access and require HTTPS."
      },
      exploitScenario: "A missing httpOnly flag increases impact from XSS, and a missing secure flag can expose cookies over plaintext HTTP.",
      recommendation: "Set httpOnly: true, secure: true, and an explicit sameSite value for sensitive cookies.",
      fixConfidence: "high"
    }));
  });

  return findings;
}
