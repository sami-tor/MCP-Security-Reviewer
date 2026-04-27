import path from "node:path";
import ts from "typescript";
import { createFinding, type Finding } from "../../../core/finding.js";
import type { ScanFileInput } from "../../types.js";
import { lineRangeForNode, parseSourceFile, snippetForNode, walkAst } from "../parser.js";

export function scanDangerousEval(input: ScanFileInput): Finding[] {
  const sourceFile = parseSourceFile(input.filePath, input.content);
  const findings: Finding[] = [];

  walkAst(sourceFile, (node) => {
    const isEvalCall = ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "eval";
    const isFunctionConstructor = ts.isNewExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "Function";

    if (!isEvalCall && !isFunctionConstructor) return;

    const range = lineRangeForNode(sourceFile, node);
    const relativeFile = path.relative(input.repoRoot, input.filePath).replaceAll(path.sep, "/");
    findings.push(createFinding({
      id: `dangerous-eval:${relativeFile}:${range.startLine}`,
      title: "Dangerous dynamic code execution",
      severity: "high",
      confidence: "high",
      status: "confirmed",
      category: "dangerous_eval",
      cwe: ["CWE-95"],
      owasp: ["A03:2021-Injection"],
      location: { file: relativeFile, startLine: range.startLine, endLine: range.endLine },
      evidence: {
        snippet: snippetForNode(sourceFile, node),
        reasoning: "The code executes a string as JavaScript, which can become remote code execution if attacker-controlled data reaches it."
      },
      exploitScenario: "An attacker who controls the evaluated string can execute arbitrary JavaScript in this process or browser context.",
      recommendation: "Remove dynamic code execution. Use a fixed dispatch table, parser, or safe expression evaluator for the specific allowed operations.",
      fixConfidence: "high"
    }));
  });

  return findings;
}
