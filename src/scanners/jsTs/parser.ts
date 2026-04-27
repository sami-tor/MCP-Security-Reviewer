import path from "node:path";
import ts from "typescript";

export interface SourcePosition {
  line: number;
  character: number;
}

export function isJavaScriptOrTypeScript(filePath: string): boolean {
  const extension = path.extname(filePath).toLowerCase();
  return [".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"].includes(extension);
}

export function parseSourceFile(filePath: string, content: string): ts.SourceFile {
  const scriptKind = filePath.endsWith(".tsx") || filePath.endsWith(".jsx") ? ts.ScriptKind.TSX : ts.ScriptKind.TS;
  return ts.createSourceFile(filePath, content, ts.ScriptTarget.Latest, true, scriptKind);
}

export function lineRangeForNode(sourceFile: ts.SourceFile, node: ts.Node): { startLine: number; endLine: number } {
  const start = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile));
  const end = sourceFile.getLineAndCharacterOfPosition(node.getEnd());
  return {
    startLine: start.line + 1,
    endLine: end.line + 1
  };
}

export function snippetForNode(sourceFile: ts.SourceFile, node: ts.Node): string {
  return node.getText(sourceFile).replace(/\s+/g, " ").slice(0, 240);
}

export function walkAst(node: ts.Node, visit: (node: ts.Node) => void): void {
  visit(node);
  node.forEachChild((child) => walkAst(child, visit));
}
