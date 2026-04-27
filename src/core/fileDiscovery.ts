import fg from "fast-glob";
import path from "node:path";
import { assertInsideRepo, resolveRepoPath } from "./pathSafety.js";

export interface DiscoverTargetFilesInput {
  repoPath: string;
  targetFiles?: string[];
  include?: string[];
  exclude?: string[];
}

const defaultInclude = [
  "**/*.{js,jsx,ts,tsx,mjs,cjs,json,md,yml,yaml,py,go,java,php,rb,sh,bash,zsh,Dockerfile,dockerfile}",
  "**/.env*",
  "**/Dockerfile"
];

const defaultExclude = [
  "**/node_modules/**",
  "**/dist/**",
  "**/build/**",
  "**/coverage/**",
  "**/.git/**"
];

export async function discoverTargetFiles(input: DiscoverTargetFilesInput): Promise<string[]> {
  const repoRoot = await resolveRepoPath(input.repoPath);

  if (input.targetFiles && input.targetFiles.length > 0) {
    return input.targetFiles.map((file) => assertInsideRepo(repoRoot, file));
  }

  const entries = await fg(input.include ?? defaultInclude, {
    cwd: repoRoot,
    absolute: true,
    onlyFiles: true,
    dot: true,
    ignore: input.exclude ?? defaultExclude
  });

  return entries
    .map((file) => assertInsideRepo(repoRoot, path.relative(repoRoot, file)))
    .sort((left, right) => left.localeCompare(right));
}
