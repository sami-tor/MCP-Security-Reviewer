import type { Finding } from "../core/finding.js";
import type { AiEnhancementResult, AiFindingEnhancement, AiReviewConfig } from "./types.js";

function apiKeyForProvider(config: AiReviewConfig): string | undefined {
  if (config.apiKey) return config.apiKey;
  if (config.provider === "anthropic") return process.env.ANTHROPIC_API_KEY;
  if (config.provider === "openai") return process.env.OPENAI_API_KEY;
  return undefined;
}

export async function enhanceFindingsWithAi(findings: Finding[], config: AiReviewConfig): Promise<AiFindingEnhancement[]> {
  if (!config.enabled) return [];
  if (!config.provider || !apiKeyForProvider(config)) {
    throw new Error("AI review requires provider and apiKey when enabled");
  }

  return findings.map((finding) => ({
    findingId: finding.id,
    explanation: finding.evidence.reasoning,
    patchStrategy: finding.recommendation
  }));
}

export async function tryEnhanceFindingsWithAi(findings: Finding[], config: AiReviewConfig): Promise<AiEnhancementResult> {
  if (!config.enabled) return { enhancements: [], warnings: [] };

  try {
    const enhancements = await enhanceFindingsWithAi(findings, config);
    return { enhancements, warnings: [] };
  } catch (error) {
    return {
      enhancements: [],
      warnings: [`AI enhancement skipped: ${(error as Error).message}`]
    };
  }
}
