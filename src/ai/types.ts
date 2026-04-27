import type { Finding } from "../core/finding.js";

export type AiProviderName = "anthropic" | "openai";

export interface AiReviewConfig {
  enabled: boolean;
  provider?: AiProviderName;
  apiKey?: string;
}

export interface AiFindingEnhancement {
  findingId: string;
  explanation: string;
  patchStrategy: string;
}

export interface AiEnhancementResult {
  enhancements: AiFindingEnhancement[];
  warnings: string[];
}

export interface AiReviewer {
  readonly provider: AiProviderName;
  enhanceFindings(findings: Finding[], config: AiReviewConfig): Promise<AiFindingEnhancement[]>;
}
