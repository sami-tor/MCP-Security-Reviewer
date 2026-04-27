import ts from "typescript";
import { createFinding, type Finding } from "../../../core/finding.js";
import type { ScanFileInput } from "../../types.js";
import { collectTaintedIdentifiers, expressionUsesTaintedInput, hasSanitizerText, relativeFile, traceForNode } from "../dataFlow.js";
import { lineRangeForNode, parseSourceFile, snippetForNode, walkAst } from "../parser.js";

const fsMethods = new Set(["readFile", "readFileSync", "writeFile", "writeFileSync", "unlink", "unlinkSync", "createReadStream", "createWriteStream", "stat", "statSync", "readdir", "readdirSync"]);

function isFsPathSink(node: ts.CallExpression): boolean {
  if (ts.isIdentifier(node.expression)) return fsMethods.has(node.expression.text);
  if (ts.isPropertyAccessExpression(node.expression)) return fsMethods.has(node.expression.name.text);
  return false;
}

export function scanPathTraversal(input: ScanFileInput): Finding[] {
  const sourceFile = parseSourceFile(input.filePath, input.content);
  const tainted = collectTaintedIdentifiers(sourceFile);
  const findings: Finding[] = [];
  const file = relativeFile(input.repoRoot, input.filePath);

  walkAst(sourceFile, (node) => {
    if (!ts.isCallExpression(node) || !isFsPathSink(node)) return;
    const firstArg = node.arguments[0];
    if (!firstArg || !ts.isExpression(firstArg)) return;
    const surroundingText = node.parent.getText(sourceFile);
    if (hasSanitizerText(surroundingText)) return;
    if (!expressionUsesTaintedInput(sourceFile, firstArg, tainted)) return;

    const range = lineRangeForNode(sourceFile, node);
    findings.push(createFinding({
      id: `path-traversal:${file}:${range.startLine}`,
      title: "Request-controlled path reaches filesystem operation",
      severity: "high",
      confidence: "medium",
      status: "needs_review",
      category: "path_traversal",
      cwe: ["CWE-22"],
      owasp: ["A01:2021-Broken Access Control"],
      location: { file, startLine: range.startLine, endLine: range.endLine },
      evidence: {
        snippet: snippetForNode(sourceFile, node),
        reasoning: "A request-controlled value is used in a filesystem path without an obvious base-directory containment check.",
        trace: traceForNode(sourceFile, file, firstArg, node, "request-controlled path value", "filesystem path operation")
      },
      exploitScenario: "An attacker could use ../ path segments or absolute paths to read or modify files outside the intended directory.",
      recommendation: "Resolve the requested path against a fixed base directory, reject paths that escape it, and avoid using raw request values as paths.",
      fixConfidence: "medium",
      metadata: { scanner: "js-ts-ast", ruleId: "path-traversal", tags: ["data-flow", "filesystem"] }
    }));
  });

  return findings;
}
