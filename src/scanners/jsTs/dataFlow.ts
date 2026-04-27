import path from "node:path";
import ts from "typescript";
import type { FindingTraceStep } from "../../core/finding.js";
import { lineRangeForNode } from "./parser.js";

const sourcePatterns = [
  /\breq\.(query|body|params|headers)\b/,
  /\brequest\.(url|body|headers|nextUrl)\b/,
  /\b(searchParams|get\(|json\(\))/,
  /\bevent\.(query|body|headers|params)\b/,
  /\bcontext\.(query|body|headers|params)\b/
];

const sanitizerPatterns = [
  /allowlist/i,
  /allowed/i,
  /sameOrigin/i,
  /isSafe/i,
  /sanitize/i,
  /validate/i,
  /normalize/i,
  /path\.relative/,
  /startsWith\(\s*["']\.\.["']\s*\)/
];

export function relativeFile(repoRoot: string, filePath: string): string {
  return path.relative(repoRoot, filePath).replaceAll(path.sep, "/");
}

export function expressionText(sourceFile: ts.SourceFile, expression: ts.Node | undefined): string {
  return expression?.getText(sourceFile) ?? "";
}

export function isRequestControlledText(text: string): boolean {
  return sourcePatterns.some((pattern) => pattern.test(text));
}

export function hasSanitizerText(text: string): boolean {
  return sanitizerPatterns.some((pattern) => pattern.test(text));
}

export function collectTaintedIdentifiers(sourceFile: ts.SourceFile): Set<string> {
  const tainted = new Set<string>();
  let changed = true;

  while (changed) {
    changed = false;
    const visit = (node: ts.Node) => {
      if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
        const initializerText = node.initializer.getText(sourceFile);
        if (isRequestControlledText(initializerText) || [...tainted].some((name) => new RegExp(`\\b${name}\\b`).test(initializerText))) {
          if (!tainted.has(node.name.text)) {
            tainted.add(node.name.text);
            changed = true;
          }
        }
      }

      if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken && ts.isIdentifier(node.left)) {
        const rightText = node.right.getText(sourceFile);
        if (isRequestControlledText(rightText) || [...tainted].some((name) => new RegExp(`\\b${name}\\b`).test(rightText))) {
          if (!tainted.has(node.left.text)) {
            tainted.add(node.left.text);
            changed = true;
          }
        }
      }

      node.forEachChild(visit);
    };

    visit(sourceFile);
  }

  return tainted;
}

export function expressionUsesTaintedInput(sourceFile: ts.SourceFile, expression: ts.Expression | undefined, tainted: Set<string>): boolean {
  if (!expression) return false;
  const text = expression.getText(sourceFile);
  if (hasSanitizerText(text)) return false;
  if (isRequestControlledText(text)) return true;
  return [...tainted].some((name) => new RegExp(`\\b${name}\\b`).test(text));
}

export function traceForNode(sourceFile: ts.SourceFile, file: string, source: ts.Node, sink: ts.Node, sourceLabel: string, sinkLabel: string): FindingTraceStep[] {
  const sourceLine = lineRangeForNode(sourceFile, source).startLine;
  const sinkLine = lineRangeForNode(sourceFile, sink).startLine;
  return [
    { kind: "source", file, line: sourceLine, label: sourceLabel },
    { kind: "sink", file, line: sinkLine, label: sinkLabel }
  ];
}

export function isSecuritySensitiveName(text: string): boolean {
  return /(token|secret|password|passwd|session|cookie|jwt|key|reset|otp|nonce|auth|credential)/i.test(text);
}

export function isStringLiteralLike(node: ts.Node | undefined): node is ts.StringLiteral | ts.NoSubstitutionTemplateLiteral {
  return !!node && (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node));
}
