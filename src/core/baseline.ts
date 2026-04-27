import { readFile } from "node:fs/promises";
import path from "node:path";
import { z } from "zod";
import type { Finding } from "./finding.js";
import { assertInsideRepo } from "./pathSafety.js";

const suppressionSchema = z.object({
  id: z.string().min(1),
  reason: z.string().min(1).optional(),
  expires: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional()
});

const baselineSchema = z.object({
  suppressions: z.array(suppressionSchema).default([])
});

export interface BaselineSuppression {
  id: string;
  reason?: string | undefined;
  expires?: string | undefined;
}

export interface BaselineLoadResult {
  suppressions: BaselineSuppression[];
  warnings: string[];
}

export interface ApplyBaselineResult {
  activeFindings: Finding[];
  suppressedFindings: Finding[];
}

function isExpired(expires: string | undefined, now: Date): boolean {
  if (!expires) return false;
  const expiry = new Date(`${expires}T23:59:59.999Z`);
  return expiry.getTime() < now.getTime();
}

export async function loadBaseline(repoRoot: string, baselinePath: string | undefined): Promise<BaselineLoadResult> {
  const requestedPath = baselinePath ?? "securemcp.baseline.json";
  const resolvedBaselinePath = assertInsideRepo(repoRoot, requestedPath);

  try {
    const raw = await readFile(resolvedBaselinePath, "utf8");
    const parsed = baselineSchema.parse(JSON.parse(raw));
    return { suppressions: parsed.suppressions, warnings: [] };
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") {
      return { suppressions: [], warnings: [] };
    }

    return {
      suppressions: [],
      warnings: [`Baseline ignored: ${path.relative(repoRoot, resolvedBaselinePath)} could not be loaded or parsed.`]
    };
  }
}

export function applyBaseline(findings: Finding[], suppressions: BaselineSuppression[], now = new Date()): ApplyBaselineResult {
  const activeSuppressionIds = new Set(suppressions.filter((suppression) => !isExpired(suppression.expires, now)).map((suppression) => suppression.id));
  const activeFindings: Finding[] = [];
  const suppressedFindings: Finding[] = [];

  for (const finding of findings) {
    if (activeSuppressionIds.has(finding.id)) {
      suppressedFindings.push(finding);
    } else {
      activeFindings.push(finding);
    }
  }

  return { activeFindings, suppressedFindings };
}

export function baselineForFindings(findings: Finding[]) {
  return {
    suppressions: findings.map((finding) => ({
      id: finding.id,
      reason: "accepted risk"
    }))
  };
}
