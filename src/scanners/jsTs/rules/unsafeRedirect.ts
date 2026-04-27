import ts from "typescript";
import { createFinding, type Finding } from "../../../core/finding.js";
import type { ScanFileInput } from "../../types.js";
import { collectTaintedIdentifiers, expressionUsesTaintedInput, hasSanitizerText, relativeFile, traceForNode } from "../dataFlow.js";
import { lineRangeForNode, parseSourceFile, snippetForNode, walkAst } from "../parser.js";

function isRedirectCall(node: ts.CallExpression): boolean {
  if (ts.isIdentifier(node.expression)) return node.expression.text === "redirect";
  if (!ts.isPropertyAccessExpression(node.expression)) return false;
  return node.expression.name.text === "redirect";
}

export function scanUnsafeRedirect(input: ScanFileInput): Finding[] {
  const sourceFile = parseSourceFile(input.filePath, input.content);
  const tainted = collectTaintedIdentifiers(sourceFile);
  const findings: Finding[] = [];
  const file = relativeFile(input.repoRoot, input.filePath);

  walkAst(sourceFile, (node) => {
    if (!ts.isCallExpression(node) || !isRedirectCall(node)) return;
    const firstArg = node.arguments[0];
    if (!firstArg || !ts.isExpression(firstArg)) return;
    const parentText = node.parent.getText(sourceFile);
    if (hasSanitizerText(parentText) || /same-origin|sameOrigin|startsWith\(["']\//.test(parentText)) return;
    if (!expressionUsesTaintedInput(sourceFile, firstArg, tainted)) return;

    const range = lineRangeForNode(sourceFile, node);
    findings.push(createFinding({
      id: `unsafe-redirect:${file}:${range.startLine}`,
      title: "Request-controlled value used as redirect target",
      severity: "medium",
      confidence: "medium",
      status: "needs_review",
      category: "unsafe_redirect",
      cwe: ["CWE-601"],
      owasp: ["A01:2021-Broken Access Control"],
      location: { file, startLine: range.startLine, endLine: range.endLine },
      evidence: {
        snippet: snippetForNode(sourceFile, node),
        reasoning: "A request-controlled value is used as a redirect destination without an obvious same-origin or allowlist check.",
        trace: traceForNode(sourceFile, file, firstArg, node, "request-controlled redirect target", "redirect sink")
      },
      exploitScenario: "An attacker could craft a link that sends users from the trusted application to a phishing or malware site.",
      recommendation: "Allow only relative paths, same-origin URLs, or destinations from an explicit allowlist before redirecting.",
      fixConfidence: "medium",
      metadata: { scanner: "js-ts-ast", ruleId: "unsafe-redirect", tags: ["data-flow", "web"] }
    }));
  });

  return findings;
}
