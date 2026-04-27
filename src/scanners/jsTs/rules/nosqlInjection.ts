import ts from "typescript";
import { createFinding, type Finding } from "../../../core/finding.js";
import type { ScanFileInput } from "../../types.js";
import { collectTaintedIdentifiers, expressionUsesTaintedInput, relativeFile, traceForNode } from "../dataFlow.js";
import { lineRangeForNode, parseSourceFile, snippetForNode, walkAst } from "../parser.js";

const mongoMethods = new Set(["find", "findOne", "deleteOne", "deleteMany", "updateOne", "updateMany", "findOneAndUpdate"]);

function isMongoQueryCall(node: ts.CallExpression): boolean {
  return ts.isPropertyAccessExpression(node.expression) && mongoMethods.has(node.expression.name.text);
}

function isDirectObjectPassThrough(sourceFile: ts.SourceFile, expression: ts.Expression, tainted: Set<string>): boolean {
  const text = expression.getText(sourceFile);
  return /\b(req|request)\.body\b/.test(text) || expressionUsesTaintedInput(sourceFile, expression, tainted);
}

export function scanNoSqlInjection(input: ScanFileInput): Finding[] {
  const sourceFile = parseSourceFile(input.filePath, input.content);
  const tainted = collectTaintedIdentifiers(sourceFile);
  const findings: Finding[] = [];
  const file = relativeFile(input.repoRoot, input.filePath);

  walkAst(sourceFile, (node) => {
    if (!ts.isCallExpression(node) || !isMongoQueryCall(node)) return;
    const firstArg = node.arguments[0];
    if (!firstArg || !ts.isExpression(firstArg)) return;
    if (!isDirectObjectPassThrough(sourceFile, firstArg, tainted)) return;

    const isDirectBody = /\b(req|request)\.body\b/.test(firstArg.getText(sourceFile));
    const range = lineRangeForNode(sourceFile, node);
    findings.push(createFinding({
      id: `nosql-injection:${file}:${range.startLine}`,
      title: "Request-controlled object reaches NoSQL query",
      severity: isDirectBody ? "high" : "medium",
      confidence: isDirectBody ? "high" : "medium",
      status: isDirectBody ? "confirmed" : "needs_review",
      category: "nosql_injection",
      cwe: ["CWE-943"],
      owasp: ["A03:2021-Injection"],
      location: { file, startLine: range.startLine, endLine: range.endLine },
      evidence: {
        snippet: snippetForNode(sourceFile, node),
        reasoning: "Request-controlled data is used as a NoSQL query filter, which can allow operator injection when objects are accepted directly.",
        trace: traceForNode(sourceFile, file, firstArg, node, "request-controlled query object", "NoSQL query filter")
      },
      exploitScenario: "An attacker could submit query operators such as $ne or $gt to bypass expected filtering or authentication logic.",
      recommendation: "Build a strongly shaped filter from validated scalar fields instead of passing request objects directly into query APIs.",
      fixConfidence: "high",
      metadata: { scanner: "js-ts-ast", ruleId: "nosql-injection", tags: ["data-flow", "database"] }
    }));
  });

  return findings;
}
