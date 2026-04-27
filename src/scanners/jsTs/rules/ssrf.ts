import ts from "typescript";
import { createFinding, type Finding } from "../../../core/finding.js";
import type { ScanFileInput } from "../../types.js";
import { collectTaintedIdentifiers, expressionUsesTaintedInput, hasSanitizerText, relativeFile, traceForNode } from "../dataFlow.js";
import { lineRangeForNode, parseSourceFile, snippetForNode, walkAst } from "../parser.js";

function isHttpClientCall(node: ts.CallExpression): boolean {
  if (ts.isIdentifier(node.expression)) return node.expression.text === "fetch";
  if (!ts.isPropertyAccessExpression(node.expression)) return false;
  const method = node.expression.name.text;
  const target = node.expression.expression.getText();
  return /^(axios|http|https)$/.test(target) && ["get", "post", "request"].includes(method);
}

export function scanSsrf(input: ScanFileInput): Finding[] {
  const sourceFile = parseSourceFile(input.filePath, input.content);
  const tainted = collectTaintedIdentifiers(sourceFile);
  const findings: Finding[] = [];
  const file = relativeFile(input.repoRoot, input.filePath);

  walkAst(sourceFile, (node) => {
    if (!ts.isCallExpression(node) || !isHttpClientCall(node)) return;
    const firstArg = node.arguments[0];
    if (!firstArg || !ts.isExpression(firstArg)) return;
    const parentText = node.parent.getText(sourceFile);
    if (hasSanitizerText(parentText) || /allowedHosts|hostname|protocol/.test(parentText)) return;
    if (!expressionUsesTaintedInput(sourceFile, firstArg, tainted)) return;

    const range = lineRangeForNode(sourceFile, node);
    findings.push(createFinding({
      id: `ssrf:${file}:${range.startLine}`,
      title: "Request-controlled URL reaches server-side HTTP client",
      severity: "high",
      confidence: "medium",
      status: "needs_review",
      category: "ssrf",
      cwe: ["CWE-918"],
      owasp: ["A10:2021-Server-Side Request Forgery"],
      location: { file, startLine: range.startLine, endLine: range.endLine },
      evidence: {
        snippet: snippetForNode(sourceFile, node),
        reasoning: "A request-controlled URL is used in a server-side HTTP request without an obvious protocol and hostname allowlist.",
        trace: traceForNode(sourceFile, file, firstArg, node, "request-controlled URL", "server-side HTTP request")
      },
      exploitScenario: "An attacker could make the server request internal services, cloud metadata endpoints, or attacker-controlled URLs.",
      recommendation: "Parse the URL and enforce an explicit protocol and hostname allowlist before making server-side requests.",
      fixConfidence: "medium",
      metadata: { scanner: "js-ts-ast", ruleId: "ssrf", tags: ["data-flow", "network"] }
    }));
  });

  return findings;
}
