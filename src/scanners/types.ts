import type { Finding } from "../core/finding.js";

export interface ScanFileInput {
  repoRoot: string;
  filePath: string;
  content: string;
}

export interface ScanRepoInput {
  repoRoot: string;
  files: string[];
}

export interface FileScanner {
  readonly name: string;
  canScan(filePath: string): boolean;
  scanFile(input: ScanFileInput): Finding[];
}

export interface RepoScanner {
  readonly name: string;
  scanRepo(input: ScanRepoInput): Promise<Finding[]>;
}
