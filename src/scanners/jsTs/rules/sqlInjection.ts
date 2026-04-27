import ts from "typescript";
import { createFinding, type Finding } from "../../../core/finding.js";
import type { ScanFileInput } from "../../types.js";
import { collectTaintedIdentifiers, expressionUsesTaintedInput, relativeFile, traceForNode } from "../dataFlow.js";
import { lineRangeForNode, parseSourceFile, snippetForNode, walkAst } from "../parser.js";

function isSqlSink(node: ts.CallExpression): boolean {
  const expressionText = node.expression.getText();
  return /\.(query|execute|raw)$/i.test(expressionText)
    || /\$queryRawUnsafe$/.test(expressionText)
    || /\$executeRawUnsafe$/.test(expressionText)
    || /raw|query|execute/i.test(expressionText);
}

function isParameterizedQuery(node: ts.CallExpression): boolean {
  const firstArg = node.arguments[0];
  return node.arguments.length >= 2 && !!firstArg && ts.isStringLiteral(firstArg);
}

function isDynamicSql(sourceFile: ts.SourceFile, expression: ts.Expression): boolean {
  const text = expression.getText(sourceFile);
  return ts.isTemplateExpression(expression)
    || ts.isBinaryExpression(expression)
    || /\$queryRawUnsafe|\$executeRawUnsafe/.test(text)
    || !ts.isStringLiteral(expression);
}

export function scanSqlInjection(input: ScanFileInput): Finding[] {
  const sourceFile = parseSourceFile(input.filePath, input.content);
  const tainted = collectTaintedIdentifiers(sourceFile);
  const findings: Finding[] = [];
  const file = relativeFile(input.repoRoot, input.filePath);

  walkAst(sourceFile, (node) => {
    if (!ts.isCallExpression(node) || !isSqlSink(node)) return;
    if (isParameterizedQuery(node)) return;

    const firstArg = node.arguments[0];
    if (!firstArg || !ts.isExpression(firstArg)) return;
    if (!isDynamicSql(sourceFile, firstArg)) return;
    if (!expressionUsesTaintedInput(sourceFile, firstArg, tainted)) return;

    const range = lineRangeForNode(sourceFile, node);
    findings.push(createFinding({
      id: `sql-injection:${file}:${range.startLine}`,
      title: "Request-controlled input reaches SQL query",
      severity: "high",
      confidence: "high",
      status: "confirmed",
      category: "sql_injection",
      cwe: ["CWE-89"],
      owasp: ["A03:2021-Injection"],
      location: { file, startLine: range.startLine, endLine: range.endLine },
      evidence: {
        snippet: snippetForNode(sourceFile, node),
        reasoning: "A request-controlled value is used to build a dynamic SQL query string.",
        trace: traceForNode(sourceFile, file, firstArg, node, "request-controlled SQL value", "SQL query execution")
      },
      exploitScenario: "An attacker could change the query structure to read, modify, or delete unintended database records.",
      recommendation: "Use parameterized queries or safe ORM APIs. Avoid unsafe raw query APIs and string-built SQL.",
      fixConfidence: "high",
      metadata: { scanner: "js-ts-ast", ruleId: "sql-injection", tags: ["data-flow", "database"] }
    }));
  });

  return findings;
}
