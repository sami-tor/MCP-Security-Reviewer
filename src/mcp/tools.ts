import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { baselineForFindings } from "../core/baseline.js";
import { runSecurityReview, type ReviewMode, type SecurityReviewResult } from "../engine/reviewEngine.js";
import { renderMarkdownReport } from "../reporting/markdown.js";
import { renderSarifReport } from "../reporting/sarif.js";

const outputFormatSchema = z.enum(["json", "markdown", "both", "sarif", "all"]).default("json");
const reviewModeSchema = z.enum(["local", "local_plus_ai"]).default("local");
const severitySchema = z.enum(["critical", "high", "medium", "low", "info"]);

const securityReviewSchema = z.object({
  repoPath: z.string().min(1),
  targetFiles: z.array(z.string()).optional(),
  mode: reviewModeSchema.optional(),
  outputFormat: outputFormatSchema.optional(),
  categories: z.array(z.string()).optional(),
  minSeverity: severitySchema.optional(),
  configPath: z.string().min(1).optional(),
  includeAiEnhancements: z.boolean().optional()
});

const reviewFileSchema = z.object({
  repoPath: z.string().min(1),
  filePath: z.string().min(1),
  mode: reviewModeSchema.optional(),
  outputFormat: outputFormatSchema.optional(),
  categories: z.array(z.string()).optional(),
  minSeverity: severitySchema.optional(),
  configPath: z.string().min(1).optional(),
  includeAiEnhancements: z.boolean().optional()
});

const reviewOnlySchema = z.object({
  repoPath: z.string().min(1),
  targetFiles: z.array(z.string()).optional(),
  mode: reviewModeSchema.optional(),
  categories: z.array(z.string()).optional(),
  minSeverity: severitySchema.optional(),
  configPath: z.string().min(1).optional()
});

export interface HealthCheckResult {
  serverName: string;
  version: string;
  privacy: {
    defaultMode: ReviewMode;
    cloudAiEnabledByDefault: false;
  };
  scanners: string[];
  supportedLanguages: string[];
  scannerFamilies: string[];
  supportedCategories: string[];
  configFile: string;
}

export interface ToolReviewResult extends SecurityReviewResult {
  markdown?: string;
  sarif?: ReturnType<typeof renderSarifReport>;
}

export interface RuleCatalogEntry {
  scanner: string;
  ruleId: string;
  category: string;
  defaultSeverity: string;
  precision: "precise" | "heuristic";
}

export async function handleHealthCheck(): Promise<HealthCheckResult> {
  return {
    serverName: "mcp-security-reviewer",
    version: "0.1.0",
    privacy: {
      defaultMode: "local",
      cloudAiEnabledByDefault: false
    },
    scanners: ["js-ts-ast", "secret-scanner", "supply-chain-scanner", "config-scanner"],
    supportedLanguages: ["JavaScript", "TypeScript", "generic repository secret scanning", "npm package metadata", "GitHub Actions", "Dockerfile"],
    scannerFamilies: ["jsTs", "secrets", "supplyChain", "config"],
    supportedCategories: ["dangerous_eval", "xss", "command_injection", "insecure_session_cookie", "sql_injection", "nosql_injection", "path_traversal", "ssrf", "unsafe_redirect", "weak_crypto", "hardcoded_secret", "secret_exposure", "supply_chain", "security_misconfiguration"],
    configFile: "securemcp.config.json"
  };
}

const ruleCatalog: RuleCatalogEntry[] = [
  { scanner: "js-ts-ast", ruleId: "dangerous-eval", category: "dangerous_eval", defaultSeverity: "high", precision: "precise" },
  { scanner: "js-ts-ast", ruleId: "sql-injection", category: "sql_injection", defaultSeverity: "high", precision: "heuristic" },
  { scanner: "js-ts-ast", ruleId: "nosql-injection", category: "nosql_injection", defaultSeverity: "high", precision: "heuristic" },
  { scanner: "js-ts-ast", ruleId: "ssrf", category: "ssrf", defaultSeverity: "high", precision: "heuristic" },
  { scanner: "js-ts-ast", ruleId: "framework-cors-credentials-wildcard", category: "cors_misconfiguration", defaultSeverity: "high", precision: "precise" },
  { scanner: "generic-security-scanner", ruleId: "python-subprocess-shell", category: "command_injection", defaultSeverity: "high", precision: "precise" },
  { scanner: "generic-security-scanner", ruleId: "unsafe-deserialization", category: "unsafe_deserialization", defaultSeverity: "high", precision: "heuristic" },
  { scanner: "supply-chain", ruleId: "lifecycle-script", category: "supply_chain", defaultSeverity: "high", precision: "precise" },
  { scanner: "config-scanner", ruleId: "github-write-all", category: "security_misconfiguration", defaultSeverity: "high", precision: "precise" }
];

function withOptionalReports(result: SecurityReviewResult, outputFormat: "json" | "markdown" | "both" | "sarif" | "all"): ToolReviewResult {
  if (outputFormat === "json") return result;
  return {
    ...result,
    ...(outputFormat === "markdown" || outputFormat === "both" || outputFormat === "all" ? { markdown: renderMarkdownReport(result) } : {}),
    ...(outputFormat === "sarif" || outputFormat === "all" ? { sarif: renderSarifReport(result) } : {})
  };
}

export async function handleSecurityReview(input: unknown): Promise<ToolReviewResult> {
  const parsed = securityReviewSchema.parse(input);
  const result = await runSecurityReview({
    repoPath: parsed.repoPath,
    ...(parsed.targetFiles ? { targetFiles: parsed.targetFiles } : {}),
    mode: parsed.mode ?? "local",
    ...(parsed.categories ? { categories: parsed.categories } : {}),
    ...(parsed.minSeverity ? { minSeverity: parsed.minSeverity } : {}),
    ...(parsed.configPath ? { configPath: parsed.configPath } : {}),
    ...(parsed.includeAiEnhancements !== undefined ? { includeAiEnhancements: parsed.includeAiEnhancements } : {})
  });

  return withOptionalReports(result, parsed.outputFormat ?? "json");
}

export async function handleReviewFile(input: unknown): Promise<ToolReviewResult> {
  const parsed = reviewFileSchema.parse(input);
  const result = await runSecurityReview({
    repoPath: parsed.repoPath,
    targetFiles: [parsed.filePath],
    mode: parsed.mode ?? "local",
    ...(parsed.categories ? { categories: parsed.categories } : {}),
    ...(parsed.minSeverity ? { minSeverity: parsed.minSeverity } : {}),
    ...(parsed.configPath ? { configPath: parsed.configPath } : {}),
    ...(parsed.includeAiEnhancements !== undefined ? { includeAiEnhancements: parsed.includeAiEnhancements } : {})
  });

  return withOptionalReports(result, parsed.outputFormat ?? "json");
}

export async function handleListRules(): Promise<{ rules: RuleCatalogEntry[] }> {
  return { rules: ruleCatalog };
}

export async function handleGenerateBaseline(input: unknown) {
  const parsed = reviewOnlySchema.parse(input);
  const review = await runSecurityReview({
    repoPath: parsed.repoPath,
    ...(parsed.targetFiles ? { targetFiles: parsed.targetFiles } : {}),
    mode: parsed.mode ?? "local",
    ...(parsed.categories ? { categories: parsed.categories } : {}),
    ...(parsed.minSeverity ? { minSeverity: parsed.minSeverity } : {}),
    ...(parsed.configPath ? { configPath: parsed.configPath } : {})
  });
  return baselineForFindings(review.findings);
}

export async function handleSecurityPosture(input: unknown) {
  const parsed = reviewOnlySchema.parse(input);
  const review = await runSecurityReview({
    repoPath: parsed.repoPath,
    ...(parsed.targetFiles ? { targetFiles: parsed.targetFiles } : {}),
    mode: parsed.mode ?? "local",
    ...(parsed.categories ? { categories: parsed.categories } : {}),
    ...(parsed.minSeverity ? { minSeverity: parsed.minSeverity } : {}),
    ...(parsed.configPath ? { configPath: parsed.configPath } : {})
  });
  return {
    summary: review.summary,
    posture: review.posture,
    topRisks: review.posture.topRisks,
    warnings: review.warnings ?? []
  };
}

const explainFindingSchema = z.object({
  findingId: z.string().min(1),
  review: z.custom<ToolReviewResult>()
});

const suggestFixSchema = z.object({
  findingId: z.string().min(1),
  review: z.custom<ToolReviewResult>(),
  style: z.enum(["explanation", "patch_strategy", "pseudo_diff"]).default("patch_strategy")
});

export interface FindingExplanationResult {
  findingId: string;
  explanation: string;
  exploitScenario: string;
  safeFix: string;
  whatNotToDo: string;
}

export interface SuggestFixResult {
  findingId: string;
  appliesChanges: false;
  style: "explanation" | "patch_strategy" | "pseudo_diff";
  patchStrategy: string;
  fixConfidence: string;
}

function findFindingOrThrow(review: ToolReviewResult, findingId: string) {
  const finding = review.findings.find((candidate) => candidate.id === findingId);
  if (!finding) {
    throw new Error(`Finding not found in review context: ${findingId}`);
  }
  return finding;
}

export async function handleExplainFinding(input: unknown): Promise<FindingExplanationResult> {
  const parsed = explainFindingSchema.parse(input);
  const finding = findFindingOrThrow(parsed.review, parsed.findingId);

  return {
    findingId: finding.id,
    explanation: finding.evidence.trace && finding.evidence.trace.length > 0
      ? `${finding.evidence.reasoning} Trace: ${finding.evidence.trace.map((step) => `${step.kind} at ${step.file}:${step.line} (${step.label})`).join(" -> ")}`
      : finding.evidence.reasoning,
    exploitScenario: finding.exploitScenario,
    safeFix: finding.recommendation,
    whatNotToDo: "Do not replace eval with Function or move the same unsafe pattern into a helper. Replace the risky primitive with a safer design."
  };
}

export async function handleSuggestFix(input: unknown): Promise<SuggestFixResult> {
  const parsed = suggestFixSchema.parse(input);
  const finding = findFindingOrThrow(parsed.review, parsed.findingId);

  return {
    findingId: finding.id,
    appliesChanges: false,
    style: parsed.style,
    patchStrategy: finding.recommendation,
    fixConfidence: finding.fixConfidence
  };
}

function jsonText(value: unknown): string {
  return JSON.stringify(value, null, 2);
}

export async function startMcpServer(): Promise<void> {
  const server = new McpServer({
    name: "mcp-security-reviewer",
    version: "0.1.0"
  });

  server.registerTool(
    "health_check",
    {
      title: "Health Check",
      description: "Return server version, enabled scanners, supported languages, and privacy defaults.",
      inputSchema: {}
    },
    async () => ({
      content: [{ type: "text", text: jsonText(await handleHealthCheck()) }]
    })
  );

  server.registerTool(
    "security_review",
    {
      title: "Security Review",
      description: "Review a repository or selected files for security findings using local scanners.",
      inputSchema: securityReviewSchema.shape
    },
    async (args) => ({
      content: [{ type: "text", text: jsonText(await handleSecurityReview(args)) }]
    })
  );

  server.registerTool(
    "review_file",
    {
      title: "Review File",
      description: "Review one file for security findings using local scanners.",
      inputSchema: reviewFileSchema.shape
    },
    async (args) => ({
      content: [{ type: "text", text: jsonText(await handleReviewFile(args)) }]
    })
  );

  server.registerTool(
    "explain_finding",
    {
      title: "Explain Finding",
      description: "Explain why a finding matters and how to fix it safely.",
      inputSchema: explainFindingSchema.shape
    },
    async (args) => ({
      content: [{ type: "text", text: jsonText(await handleExplainFinding(args)) }]
    })
  );

  server.registerTool(
    "suggest_fix",
    {
      title: "Suggest Fix",
      description: "Return suggest-only fix guidance for a finding. This never edits files.",
      inputSchema: suggestFixSchema.shape
    },
    async (args) => ({
      content: [{ type: "text", text: jsonText(await handleSuggestFix(args)) }]
    })
  );

  server.registerTool(
    "list_rules",
    {
      title: "List Rules",
      description: "Return scanner rule metadata and precision levels.",
      inputSchema: {}
    },
    async () => ({
      content: [{ type: "text", text: jsonText(await handleListRules()) }]
    })
  );

  server.registerTool(
    "generate_baseline",
    {
      title: "Generate Baseline",
      description: "Return suggest-only baseline JSON for current findings. This never writes files.",
      inputSchema: reviewOnlySchema.shape
    },
    async (args) => ({
      content: [{ type: "text", text: jsonText(await handleGenerateBaseline(args)) }]
    })
  );

  server.registerTool(
    "security_posture",
    {
      title: "Security Posture",
      description: "Return only summary, posture, top risks, and warnings for a review.",
      inputSchema: reviewOnlySchema.shape
    },
    async (args) => ({
      content: [{ type: "text", text: jsonText(await handleSecurityPosture(args)) }]
    })
  );

  const transport = new StdioServerTransport();
  await server.connect(transport);
}
