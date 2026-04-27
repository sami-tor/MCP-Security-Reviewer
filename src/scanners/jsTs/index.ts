import type { FileScanner, ScanFileInput } from "../types.js";
import { isJavaScriptOrTypeScript } from "./parser.js";
import { scanCommandInjection } from "./rules/commandInjection.js";
import { scanDangerousEval } from "./rules/dangerousEval.js";
import { scanFrameworkSecurity } from "./rules/frameworkSecurity.js";
import { scanInsecureCookies } from "./rules/insecureCookies.js";
import { scanNoSqlInjection } from "./rules/nosqlInjection.js";
import { scanPathTraversal } from "./rules/pathTraversal.js";
import { scanSqlInjection } from "./rules/sqlInjection.js";
import { scanSsrf } from "./rules/ssrf.js";
import { scanUnsafeHtml } from "./rules/unsafeHtml.js";
import { scanUnsafeRedirect } from "./rules/unsafeRedirect.js";
import { scanWeakCrypto } from "./rules/weakCrypto.js";

const rules = [
  scanDangerousEval,
  scanUnsafeHtml,
  scanCommandInjection,
  scanInsecureCookies,
  scanSqlInjection,
  scanNoSqlInjection,
  scanPathTraversal,
  scanSsrf,
  scanUnsafeRedirect,
  scanWeakCrypto,
  scanFrameworkSecurity
];

export const jsTsScanner: FileScanner = {
  name: "js-ts-ast",
  canScan(filePath: string): boolean {
    return isJavaScriptOrTypeScript(filePath);
  },
  scanFile(input: ScanFileInput) {
    return rules.flatMap((rule) => rule(input));
  }
};
