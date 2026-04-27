import path from "node:path";
import ts from "typescript";
import { createFinding, type Finding } from "../../../core/finding.js";
import type { ScanFileInput } from "../../types.js";
import { lineRangeForNode, parseSourceFile, snippetForNode, walkAst } from "../parser.js";

function isInnerHtmlAssignment(node: ts.Node): node is ts.BinaryExpression {
  return ts.isBinaryExpression(node)
    && node.operatorToken.kind === ts.SyntaxKind.EqualsToken
    && ts.isPropertyAccessExpression(node.left)
    && node.left.name.text === "innerHTML";
}

function isDangerouslySetInnerHtml(node: ts.Node): boolean {
  return ts.isJsxAttribute(node) && ts.isIdentifier(node.name) && node.name.text === "dangerouslySetInnerHTML";
}

export function scanUnsafeHtml(input: ScanFileInput): Finding[] {
  const sourceFile = parseSourceFile(input.filePath, input.content);
  const findings: Finding[] = [];

  walkAst(sourceFile, (node) => {
    if (!isInnerHtmlAssignment(node) && !isDangerouslySetInnerHtml(node)) return;

    const range = lineRangeForNode(sourceFile, node);
    const relativeFile = path.relative(input.repoRoot, input.filePath).replaceAll(path.sep, "/");
    findings.push(createFinding({
      id: `unsafe-html:${relativeFile}:${range.startLine}`,
      title: "Unsafe HTML injection sink",
      severity: "high",
      confidence: "medium",
      status: "needs_review",
      category: "xss",
      cwe: ["CWE-79"],
      owasp: ["A03:2021-Injection"],
      location: { file: relativeFile, startLine: range.startLine, endLine: range.endLine },
      evidence: {
        snippet: snippetForNode(sourceFile, node),
        reasoning: "The code writes HTML directly into the DOM. This is exploitable if the value can contain attacker-controlled markup."
      },
      exploitScenario: "An attacker could inject script-capable markup that runs in another user's browser if untrusted input reaches this sink.",
      recommendation: "Prefer textContent or normal JSX escaping. If HTML is required, sanitize with a proven HTML sanitizer before this sink.",
      fixConfidence: "medium"
    }));
  });

  return findings;
}
