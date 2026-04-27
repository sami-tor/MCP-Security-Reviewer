import { stat } from "node:fs/promises";
import path from "node:path";

export async function resolveRepoPath(repoPath: string): Promise<string> {
  const resolved = path.resolve(repoPath);
  let stats;

  try {
    stats = await stat(resolved);
  } catch {
    throw new Error(`Repository path does not exist: ${repoPath}`);
  }

  if (!stats.isDirectory()) {
    throw new Error(`Repository path is not a directory: ${repoPath}`);
  }

  return resolved;
}

export function assertInsideRepo(repoRoot: string, candidatePath: string): string {
  const resolvedRepo = path.resolve(repoRoot);
  const resolvedCandidate = path.resolve(resolvedRepo, candidatePath);
  const relative = path.relative(resolvedRepo, resolvedCandidate);

  if (relative.startsWith("..") || path.isAbsolute(relative)) {
    throw new Error(`Path escapes repository: ${candidatePath}`);
  }

  return resolvedCandidate;
}
