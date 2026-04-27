import { readFile } from "node:fs/promises";
import { tryEnhanceFindingsWithAi } from "../ai/reviewer.js";
import { loadSecurityReviewConfig, mergeToolOptions, type SecurityReviewConfig } from "../config/config.js";
import { applyBaseline, loadBaseline } from "../core/baseline.js";
import { FINDING_SCHEMA_VERSION, normalizeSeverityRank, sortFindings, type Finding, type Severity } from "../core/finding.js";
import { discoverTargetFiles } from "../core/fileDiscovery.js";
import { resolveRepoPath } from "../core/pathSafety.js";
import { configScanner } from "../scanners/config/index.js";
import { genericScanner } from "../scanners/generic/index.js";
import { jsTsScanner } from "../scanners/jsTs/index.js";
import { secretScanner } from "../scanners/secrets/index.js";
import { supplyChainScanner } from "../scanners/supplyChain/index.js";
import type { FileScanner, RepoScanner } from "../scanners/types.js";
import { calculateSecurityPosture, type SecurityPosture } from "./posture.js";

export type ReviewMode = "local" | "local_plus_ai";

export interface SecurityReviewInput {
  repoPath: string;
  targetFiles?: string[];
  mode?: ReviewMode;
  categories?: string[];
  minSeverity?: Severity;
  configPath?: string;
  includeAiEnhancements?: boolean;
}

export interface ReviewSummary {
  totalFindings: number;
  bySeverity: Record<Severity, number>;
  confirmed: number;
  needsReview: number;
  suppressed: number;
}

export interface SecurityReviewResult {
  schemaVersion: typeof FINDING_SCHEMA_VERSION;
  mode: ReviewMode;
  repoPath: string;
  scanners: string[];
  summary: ReviewSummary;
  findings: Finding[];
  suppressedFindings?: Finding[];
  posture: SecurityPosture;
  warnings?: string[];
}

interface NamedFileScanner extends FileScanner {
  family: keyof SecurityReviewConfig["scanners"];
}

interface NamedRepoScanner extends RepoScanner {
  family: keyof SecurityReviewConfig["scanners"];
}

const fileScanners: NamedFileScanner[] = [
  { ...jsTsScanner, family: "jsTs" },
  { ...genericScanner, family: "generic" }
];
const repoScanners: NamedRepoScanner[] = [
  { ...secretScanner, family: "secrets" },
  { ...supplyChainScanner, family: "supplyChain" },
  { ...configScanner, family: "config" }
];

function emptySeverityCounts(): Record<Severity, number> {
  return {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0
  };
}

function summarize(findings: Finding[], suppressed = 0): ReviewSummary {
  const bySeverity = emptySeverityCounts();
  let confirmed = 0;
  let needsReview = 0;

  for (const finding of findings) {
    bySeverity[finding.severity] += 1;
    if (finding.status === "confirmed") confirmed += 1;
    if (finding.status === "needs_review") needsReview += 1;
  }

  return {
    totalFindings: findings.length,
    bySeverity,
    confirmed,
    needsReview,
    suppressed
  };
}

function dedupeFindings(findings: Finding[]): Finding[] {
  const byId = new Map<string, Finding>();
  for (const finding of findings) {
    byId.set(finding.id, finding);
  }
  return [...byId.values()];
}

function filterFindings(findings: Finding[], input: SecurityReviewInput, config: SecurityReviewConfig): Finding[] {
  const minRank = normalizeSeverityRank(input.minSeverity ?? config.minSeverity);
  const categories = new Set(input.categories ?? []);
  return findings.filter((finding) => {
    if (normalizeSeverityRank(finding.severity) < minRank) return false;
    if (categories.size > 0 && !categories.has(finding.category)) return false;
    return true;
  });
}

function enabledFileScanners(config: SecurityReviewConfig): NamedFileScanner[] {
  return fileScanners.filter((scanner) => config.scanners[scanner.family]);
}

function enabledRepoScanners(config: SecurityReviewConfig): NamedRepoScanner[] {
  return repoScanners.filter((scanner) => config.scanners[scanner.family]);
}

export async function runSecurityReview(input: SecurityReviewInput): Promise<SecurityReviewResult> {
  const repoRoot = await resolveRepoPath(input.repoPath);
  const loadedConfig = await loadSecurityReviewConfig({ repoRoot, ...(input.configPath ? { configPath: input.configPath } : {}) });
  const config = mergeToolOptions(loadedConfig, {
    ...(input.mode ? { mode: input.mode } : {}),
    ...(input.minSeverity ? { minSeverity: input.minSeverity } : {})
  });
  const files = await discoverTargetFiles(input.targetFiles
    ? { repoPath: repoRoot, targetFiles: input.targetFiles }
    : { repoPath: repoRoot, ...(config.include ? { include: config.include } : {}), ...(config.exclude ? { exclude: config.exclude } : {}) });
  const findings: Finding[] = [];
  const activeFileScanners = enabledFileScanners(config);
  const activeRepoScanners = enabledRepoScanners(config);

  for (const filePath of files) {
    const matchingScanners = activeFileScanners.filter((scanner) => scanner.canScan(filePath));
    if (matchingScanners.length === 0) continue;

    const content = await readFile(filePath, "utf8");
    for (const scanner of matchingScanners) {
      findings.push(...scanner.scanFile({ repoRoot, filePath, content }));
    }
  }

  for (const scanner of activeRepoScanners) {
    findings.push(...await scanner.scanRepo({ repoRoot, files }));
  }

  const rankedBeforeBaseline = sortFindings(filterFindings(dedupeFindings(findings), input, config));
  const warnings: string[] = [];
  const baseline = await loadBaseline(repoRoot, config.baselinePath);
  warnings.push(...baseline.warnings);
  const baselineResult = applyBaseline(rankedBeforeBaseline, baseline.suppressions);
  const ranked = baselineResult.activeFindings;
  const suppressedFindings = baselineResult.suppressedFindings;

  if (config.mode === "local_plus_ai") {
    if (input.includeAiEnhancements && config.ai.enabled) {
      const aiResult = await tryEnhanceFindingsWithAi(ranked, {
        enabled: true,
        ...(config.ai.provider ? { provider: config.ai.provider } : {})
      });
      warnings.push(...aiResult.warnings);
    } else {
      warnings.push("AI enhancement skipped: local_plus_ai requires includeAiEnhancements and enabled AI config.");
    }
  }

  return {
    schemaVersion: FINDING_SCHEMA_VERSION,
    mode: config.mode,
    repoPath: repoRoot,
    scanners: [...activeFileScanners.map((scanner) => scanner.name), ...activeRepoScanners.map((scanner) => scanner.name)],
    summary: summarize(ranked, suppressedFindings.length),
    findings: ranked,
    ...(suppressedFindings.length > 0 ? { suppressedFindings } : {}),
    posture: calculateSecurityPosture(ranked, suppressedFindings),
    ...(warnings.length > 0 ? { warnings } : {})
  };
}
