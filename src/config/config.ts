import { readFile } from "node:fs/promises";
import path from "node:path";
import { z } from "zod";
import type { AiProviderName } from "../ai/types.js";
import type { ReviewMode } from "../engine/reviewEngine.js";
import { assertInsideRepo } from "../core/pathSafety.js";
import type { Severity } from "../core/finding.js";

const severitySchema = z.enum(["critical", "high", "medium", "low", "info"]);
const modeSchema = z.enum(["local", "local_plus_ai"]);
const aiProviderSchema = z.enum(["anthropic", "openai"]);

export const securityReviewConfigSchema = z.object({
  mode: modeSchema.optional(),
  include: z.array(z.string().min(1)).optional(),
  exclude: z.array(z.string().min(1)).optional(),
  minSeverity: severitySchema.optional(),
  baselinePath: z.string().min(1).optional(),
  scanners: z.object({
    jsTs: z.boolean().optional(),
    secrets: z.boolean().optional(),
    supplyChain: z.boolean().optional(),
    config: z.boolean().optional(),
    generic: z.boolean().optional()
  }).optional(),
  ai: z.object({
    enabled: z.boolean().optional(),
    provider: aiProviderSchema.optional()
  }).optional()
});

export interface ScannerFamilyConfig {
  jsTs: boolean;
  secrets: boolean;
  supplyChain: boolean;
  config: boolean;
  generic: boolean;
}

export interface AiConfig {
  enabled: boolean;
  provider?: AiProviderName;
}

export interface SecurityReviewConfig {
  mode: ReviewMode;
  include?: string[];
  exclude?: string[];
  minSeverity: Severity;
  baselinePath?: string;
  scanners: ScannerFamilyConfig;
  ai: AiConfig;
}

export interface LoadSecurityReviewConfigInput {
  repoRoot: string;
  configPath?: string;
}

const defaultScanners: ScannerFamilyConfig = {
  jsTs: true,
  secrets: true,
  supplyChain: true,
  config: true,
  generic: true
};

export const defaultSecurityReviewConfig: SecurityReviewConfig = {
  mode: "local",
  minSeverity: "info",
  scanners: defaultScanners,
  ai: {
    enabled: false
  }
};

function mergeConfig(parsed: z.infer<typeof securityReviewConfigSchema>): SecurityReviewConfig {
  const scanners: ScannerFamilyConfig = {
    jsTs: parsed.scanners?.jsTs ?? defaultScanners.jsTs,
    secrets: parsed.scanners?.secrets ?? defaultScanners.secrets,
    supplyChain: parsed.scanners?.supplyChain ?? defaultScanners.supplyChain,
    config: parsed.scanners?.config ?? defaultScanners.config,
    generic: parsed.scanners?.generic ?? defaultScanners.generic
  };
  const ai: AiConfig = {
    enabled: parsed.ai?.enabled ?? false,
    ...(parsed.ai?.provider ? { provider: parsed.ai.provider } : {})
  };

  return {
    mode: parsed.mode ?? "local",
    ...(parsed.include ? { include: parsed.include } : {}),
    ...(parsed.exclude ? { exclude: parsed.exclude } : {}),
    minSeverity: parsed.minSeverity ?? "info",
    ...(parsed.baselinePath ? { baselinePath: parsed.baselinePath } : {}),
    scanners,
    ai
  };
}

export async function loadSecurityReviewConfig(input: LoadSecurityReviewConfigInput): Promise<SecurityReviewConfig> {
  const requestedPath = input.configPath ?? "securemcp.config.json";
  const resolvedConfigPath = assertInsideRepo(input.repoRoot, requestedPath);

  try {
    const raw = await readFile(resolvedConfigPath, "utf8");
    const parsed = securityReviewConfigSchema.parse(JSON.parse(raw));
    return mergeConfig(parsed);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT" && !input.configPath) {
      return defaultSecurityReviewConfig;
    }

    if (error instanceof SyntaxError) {
      throw new Error(`Invalid JSON in security review config: ${path.relative(input.repoRoot, resolvedConfigPath)}`);
    }

    throw error;
  }
}

export function mergeToolOptions(config: SecurityReviewConfig, options: {
  mode?: ReviewMode;
  minSeverity?: Severity;
}): SecurityReviewConfig {
  return {
    ...config,
    mode: options.mode ?? config.mode,
    minSeverity: options.minSeverity ?? config.minSeverity
  };
}
