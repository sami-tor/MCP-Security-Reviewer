import { readFile } from "node:fs/promises";
import path from "node:path";
import { createFinding, type Confidence, type Finding, type FindingStatus, type Severity } from "../../core/finding.js";
import type { RepoScanner } from "../types.js";

interface PackageJson {
  scripts?: Record<string, string>;
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
  peerDependencies?: Record<string, string>;
}

const lifecycleScripts = new Set(["preinstall", "install", "postinstall", "prepare"]);
const remoteExecutionPattern = /\b(curl|wget|Invoke-WebRequest|iwr)\b.*\b(bash|sh|node|powershell|pwsh)\b|\b(node\s+-e|powershell|pwsh)\b/i;
const riskyVersionPattern = /^(\*|latest)$|git\+|github:|https?:\/\/.*\.(tgz|tar\.gz)/i;
const commonPackages = ["express", "react", "lodash", "typescript", "axios", "vite", "next", "mongoose", "eslint"];

function lineOf(content: string, needle: string): number {
  const index = content.indexOf(needle);
  return index === -1 ? 1 : content.slice(0, index).split("\n").length;
}

function dependenciesOf(pkg: PackageJson): Record<string, string> {
  return {
    ...pkg.dependencies,
    ...pkg.devDependencies,
    ...pkg.optionalDependencies,
    ...pkg.peerDependencies
  };
}

function createSupplyFinding(input: {
  repoRoot: string;
  filePath: string;
  line: number;
  idPart: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  status: FindingStatus;
  snippet: string;
  reasoning: string;
  recommendation: string;
  tags?: string[];
  riskScore?: number;
}): Finding {
  const relativeFile = path.relative(input.repoRoot, input.filePath).replaceAll(path.sep, "/");
  return createFinding({
    id: `supply-chain:${relativeFile}:${input.line}:${input.idPart}`,
    title: input.title,
    severity: input.severity,
    confidence: input.confidence,
    status: input.status,
    category: "supply_chain",
    cwe: ["CWE-829"],
    owasp: ["A06:2021-Vulnerable and Outdated Components"],
    location: { file: relativeFile, startLine: input.line, endLine: input.line },
    evidence: {
      snippet: input.snippet,
      reasoning: input.riskScore ? `${input.reasoning} Dependency risk score: ${input.riskScore}/100.` : input.reasoning
    },
    exploitScenario: "A malicious or weakly controlled dependency or install script can execute code during install or introduce compromised code into the application.",
    recommendation: input.recommendation,
    fixConfidence: input.confidence,
    metadata: { scanner: "supply-chain", ruleId: input.idPart, tags: ["dependency", "supply-chain", ...(input.tags ?? [])], ...(input.riskScore ? { riskScore: input.riskScore } : {}) }
  });
}

function isSuspiciousPrivateName(name: string): boolean {
  return !name.startsWith("@") && /(internal|private|corp|company|platform|shared)/i.test(name);
}

function isCloseToCommonPackage(name: string): boolean {
  return commonPackages.some((common) => name !== common && Math.abs(name.length - common.length) <= 2 && [...common].filter((char, index) => name[index] !== char).length <= 2);
}

export const supplyChainScanner: RepoScanner = {
  name: "supply-chain-scanner",
  async scanRepo(input) {
    const packagePath = input.files.find((file) => path.basename(file) === "package.json");
    if (!packagePath) return [];

    const content = await readFile(packagePath, "utf8");
    const pkg = JSON.parse(content) as PackageJson;
    const findings: Finding[] = [];

    for (const [scriptName, script] of Object.entries(pkg.scripts ?? {})) {
      if (lifecycleScripts.has(scriptName) && /\b(curl|wget|bash|sh|node\s+-e|powershell|pwsh)\b/i.test(script)) {
        findings.push(createSupplyFinding({
          repoRoot: input.repoRoot,
          filePath: packagePath,
          line: lineOf(content, `"${scriptName}"`),
          idPart: `lifecycle-${scriptName}`,
          title: "Dangerous npm lifecycle script",
          severity: "high",
          confidence: "high",
          status: "confirmed",
          snippet: `"${scriptName}": "${script}"`,
          reasoning: "An npm lifecycle script runs shell-heavy commands automatically during install or publishing workflows.",
          recommendation: "Remove install-time shell execution or replace it with a reviewed local build step that does not download or execute remote content.",
          tags: ["lifecycle-script", "remote-execution"],
          riskScore: 95
        }));
      } else if (remoteExecutionPattern.test(script)) {
        findings.push(createSupplyFinding({
          repoRoot: input.repoRoot,
          filePath: packagePath,
          line: lineOf(content, `"${scriptName}"`),
          idPart: `remote-script-${scriptName}`,
          title: "Package script downloads or executes remote content",
          severity: "high",
          confidence: "high",
          status: "confirmed",
          snippet: `"${scriptName}": "${script}"`,
          reasoning: "The package script appears to download or execute code through shell tooling.",
          recommendation: "Pin reviewed tooling as dependencies and avoid piping remote content into shells or inline interpreters.",
          tags: ["remote-execution"],
          riskScore: 90
        }));
      }
    }

    const lockPath = input.files.find((file) => path.basename(file) === "package-lock.json");
    const lockContent = lockPath ? await readFile(lockPath, "utf8") : "";

    for (const [name, version] of Object.entries(dependenciesOf(pkg))) {
      if (riskyVersionPattern.test(version)) {
        findings.push(createSupplyFinding({
          repoRoot: input.repoRoot,
          filePath: packagePath,
          line: lineOf(content, `"${name}"`),
          idPart: `risky-version-${name}`,
          title: "Risky dependency version source",
          severity: "medium",
          confidence: "medium",
          status: "needs_review",
          snippet: `"${name}": "${version}"`,
          reasoning: "The dependency uses a broad, moving, or remote version source that weakens reproducibility.",
          recommendation: "Pin dependencies to reviewed registry versions and commit a lockfile.",
          tags: ["unpinned"],
          riskScore: 55
        }));
      }

      if (lockPath && !lockContent.includes(`"node_modules/${name}"`) && !lockContent.includes(`"${name}"`)) {
        findings.push(createSupplyFinding({
          repoRoot: input.repoRoot,
          filePath: packagePath,
          line: lineOf(content, `"${name}"`),
          idPart: `lock-drift-${name}`,
          title: "Declared dependency missing from lockfile",
          severity: "medium",
          confidence: "medium",
          status: "needs_review",
          snippet: `"${name}": "${version}"`,
          reasoning: "The dependency appears in package.json but not in the lockfile, which can indicate lockfile drift.",
          recommendation: "Regenerate the lockfile in a trusted environment and review dependency changes.",
          tags: ["lockfile-drift"],
          riskScore: 65
        }));
      }

      if (isSuspiciousPrivateName(name) || isCloseToCommonPackage(name)) {
        findings.push(createSupplyFinding({
          repoRoot: input.repoRoot,
          filePath: packagePath,
          line: lineOf(content, `"${name}"`),
          idPart: `suspicious-name-${name}`,
          title: "Dependency name may need supply-chain review",
          severity: "low",
          confidence: "low",
          status: "needs_review",
          snippet: `"${name}": "${version}"`,
          reasoning: "The dependency name looks private-like without a scope or visually close to a common package.",
          recommendation: "Confirm the package identity, ownership, and intended namespace before trusting it.",
          tags: [isSuspiciousPrivateName(name) ? "private-name" : "typosquat-signal"],
          riskScore: 30
        }));
      }
    }

    return findings;
  }
};
