import path from "node:path";
import ts from "typescript";
import { createFinding, type Finding } from "../../../core/finding.js";
import type { ScanFileInput } from "../../types.js";
import { lineRangeForNode, parseSourceFile, snippetForNode, walkAst } from "../parser.js";

function isExecExpression(expression: ts.Expression): boolean {
  if (ts.isIdentifier(expression)) return expression.text === "exec";
  if (ts.isPropertyAccessExpression(expression)) return expression.name.text === "exec";
  return false;
}

function isDynamicCommand(expression: ts.Expression): boolean {
  return ts.isTemplateExpression(expression)
    || ts.isNoSubstitutionTemplateLiteral(expression)
    || ts.isBinaryExpression(expression)
    || ts.isIdentifier(expression)
    || ts.isCallExpression(expression);
}

export function scanCommandInjection(input: ScanFileInput): Finding[] {
  const sourceFile = parseSourceFile(input.filePath, input.content);
  const findings: Finding[] = [];

  walkAst(sourceFile, (node) => {
    if (!ts.isCallExpression(node)) return;
    if (!isExecExpression(node.expression)) return;

    const firstArg = node.arguments[0];
    if (!firstArg || !isDynamicCommand(firstArg)) return;

    const range = lineRangeForNode(sourceFile, node);
    const relativeFile = path.relative(input.repoRoot, input.filePath).replaceAll(path.sep, "/");
    findings.push(createFinding({
      id: `command-injection:${relativeFile}:${range.startLine}`,
      title: "Shell command built from dynamic input",
      severity: "high",
      confidence: "high",
      status: "confirmed",
      category: "command_injection",
      cwe: ["CWE-78"],
      owasp: ["A03:2021-Injection"],
      location: { file: relativeFile, startLine: range.startLine, endLine: range.endLine },
      evidence: {
        snippet: snippetForNode(sourceFile, node),
        reasoning: "child_process.exec runs through a shell. Dynamic command strings can execute unintended commands when attacker-controlled data reaches them."
      },
      exploitScenario: "An attacker can include shell metacharacters in the dynamic value to run additional commands.",
      recommendation: "Use execFile or spawn with a fixed executable and an argument array. Validate arguments against an allowlist before execution.",
      fixConfidence: "high"
    }));
  });

  return findings;
}
