# MCP Security Reviewer

Local-first MCP security reviewer for AI coding assistants.

This project exposes a defensive security review engine through MCP so AI coding assistants can review repositories, explain vulnerabilities, suggest safe fixes, generate security posture summaries, and export findings without editing files or running unsafe checks.

## What it does

MCP Security Reviewer helps AI tools review code for security issues with structured evidence and low-noise findings.

It is designed for:

- Developers using AI coding assistants during implementation or pull-request review.
- Security engineers who want a transparent local scanner with explainable results.
- AI tool builders who need a provider-agnostic MCP security review server.

The server is local-first by default. It does not execute project code, install dependencies, exploit targets, run denial-of-service checks, or auto-apply patches.

## Features

### MCP tools

The server exposes these MCP tools:

- `health_check` — returns server metadata, scanner families, supported categories, and privacy defaults.
- `security_review` — reviews a repository or selected files.
- `review_file` — reviews one file.
- `explain_finding` — explains why a finding matters and how it can be fixed safely.
- `suggest_fix` — returns suggest-only fix guidance without editing files.
- `list_rules` — lists scanner rules, categories, default severity, and precision level.
- `generate_baseline` — returns baseline JSON for current findings without writing files.
- `security_posture` — returns only summary, score, grade, top risks, and warnings.

### Output formats

Supported review output formats:

- `json`
- `markdown`
- `both`
- `sarif`
- `all`

SARIF output can be consumed by security tooling and code scanning workflows.

### JavaScript and TypeScript analysis

The JS/TS scanner uses the TypeScript compiler API instead of regex-only checks.

Current rule coverage includes:

- Dangerous dynamic code execution: `eval`, `new Function`.
- Unsafe HTML sinks: `innerHTML`, `dangerouslySetInnerHTML`.
- Command injection through dynamic shell execution.
- Insecure cookie/session flags.
- SQL injection through dynamic query construction.
- NoSQL injection through request-controlled query objects.
- Path traversal into filesystem APIs.
- SSRF through server-side HTTP clients.
- Unsafe redirects.
- Weak crypto and security-sensitive `Math.random` usage.
- Hardcoded crypto/JWT-like secrets.
- Framework-aware checks:
  - CORS wildcard with credentials.
  - Helmet CSP disabled.
  - Sensitive Express routes with no obvious authorization check.

### Generic multi-language scanner

The generic scanner adds conservative coverage for common risky patterns in:

- Python
- Go
- Java
- PHP
- Ruby
- shell scripts

Current generic checks include:

- Shell execution primitives.
- Python `subprocess` with `shell=True`.
- Go `exec.Command("sh", "-c", ...)`.
- Unsafe deserialization such as `pickle.loads`, `yaml.load`, Java `ObjectInputStream`, and PHP `unserialize`.
- Debug mode enabled.
- TLS verification disabled.

### Repository scanners

Repository-level scanners include:

- Secret scanning with masked output.
- npm supply-chain checks.
- package script and lifecycle script review.
- Risky dependency version detection.
- Lockfile drift detection.
- Dependency confusion and typosquat signals.
- GitHub Actions security checks.
- Dockerfile security checks.
- `.env*` and public environment variable checks.

### Security posture summary

Every review includes a deterministic posture summary:

- Numeric score from 0 to 100.
- Letter grade: `A`, `B`, `C`, `D`, or `F`.
- Top risks.
- Recommended next steps.

The score is not a compliance claim. It is a prioritization signal for developers and AI assistants.

### Baseline support

Known findings can be suppressed with a local baseline file:

```json
{
  "suppressions": [
    {
      "id": "finding-id",
      "reason": "accepted risk",
      "expires": "2026-12-31"
    }
  ]
}
```

Suppressed findings are not hidden silently. Reviews report:

- active findings
- suppressed findings
- suppressed count

Expired suppressions are ignored.

### Optional AI enhancement seam

The project includes an opt-in AI enhancement seam. Local deterministic scanning remains the source of findings.

AI mode is disabled by default and must be explicitly requested. The system is designed so secrets are masked before output and before any AI enhancement path.

## Safety model

This tool is defensive and non-destructive.

It does not:

- Execute reviewed project code.
- Install dependencies.
- Run package scripts.
- Perform live exploitation.
- Perform denial-of-service checks.
- Attempt credential attacks.
- Auto-edit files.
- Send code to cloud AI providers by default.

Findings with weaker evidence are marked as `needs_review` instead of being overstated as confirmed vulnerabilities.

## Installation from source

Requirements:

- Node.js 20 or newer
- npm

Install dependencies:

```bash
npm install
```

Build:

```bash
npm run build
```

Run typecheck and tests:

```bash
npm run check
```

Start the MCP server:

```bash
node dist/src/index.js
```

## MCP client configuration

After building, point your MCP client at the compiled server entrypoint.

Example MCP server entry:

```json
{
  "mcpServers": {
    "securemcp": {
      "command": "node",
      "args": ["/absolute/path/to/mcp-security-reviewer/dist/src/index.js"]
    }
  }
}
```

On Windows, use an absolute path such as:

```json
{
  "mcpServers": {
    "securemcp": {
      "command": "node",
      "args": ["C:/Users/YourName/path/to/mcp-security-reviewer/dist/src/index.js"]
    }
  }
}
```

## Example MCP tool inputs

### Review a repository

```json
{
  "repoPath": "/path/to/project",
  "outputFormat": "all"
}
```

### Review selected files

```json
{
  "repoPath": "/path/to/project",
  "targetFiles": ["src/api/users.ts", "src/auth/session.ts"],
  "outputFormat": "markdown"
}
```

### Filter by category

```json
{
  "repoPath": "/path/to/project",
  "categories": ["sql_injection", "ssrf", "path_traversal"],
  "minSeverity": "medium"
}
```

### Generate a baseline suggestion

```json
{
  "repoPath": "/path/to/project",
  "targetFiles": ["src/legacy.ts"]
}
```

The `generate_baseline` tool returns JSON. It does not write the baseline file for you.

## Configuration

Create `securemcp.config.json` in the repository being reviewed.

Example:

```json
{
  "mode": "local",
  "include": ["src/**/*.ts", "src/**/*.tsx", "Dockerfile", ".github/workflows/*.yml"],
  "exclude": ["node_modules/**", "dist/**", "coverage/**"],
  "minSeverity": "low",
  "baselinePath": "securemcp.baseline.json",
  "scanners": {
    "jsTs": true,
    "secrets": true,
    "supplyChain": true,
    "config": true,
    "generic": true
  },
  "ai": {
    "enabled": false,
    "provider": "anthropic"
  }
}
```

API keys should not be stored in this config file.

## Finding schema

Findings include:

- stable ID
- title
- severity
- confidence
- status: `confirmed` or `needs_review`
- category
- CWE and OWASP mapping
- file location
- masked evidence snippet
- reasoning
- optional trace
- exploit scenario
- recommendation
- fix confidence
- optional metadata such as scanner, rule ID, tags, and risk score

Example shape:

```json
{
  "id": "sql-injection:src/api/users.ts:42",
  "title": "Request-controlled input reaches SQL query",
  "severity": "high",
  "confidence": "high",
  "status": "confirmed",
  "category": "sql_injection",
  "cwe": ["CWE-89"],
  "owasp": ["A03:2021-Injection"],
  "location": {
    "file": "src/api/users.ts",
    "startLine": 42,
    "endLine": 42
  },
  "evidence": {
    "snippet": "db.query(`select * from users where id = ${id}`)",
    "reasoning": "A request-controlled value is used to build a dynamic SQL query string."
  },
  "exploitScenario": "An attacker could change the query structure to read or modify unintended database records.",
  "recommendation": "Use parameterized queries or safe ORM APIs.",
  "fixConfidence": "high"
}
```

## Development

Run tests:

```bash
npm test
```

Run typecheck:

```bash
npm run typecheck
```

Run everything:

```bash
npm run check
```

Build:

```bash
npm run build
```

Smoke-start the MCP server:

```bash
timeout 2s node dist/src/index.js
```

## Project structure

```text
src/
  ai/                 optional AI enhancement seam
  config/             config loader and validation
  core/               finding schema, path safety, file discovery, masking, baseline
  engine/             review orchestration and posture scoring
  mcp/                MCP tools and server startup
  reporting/          Markdown and SARIF output
  scanners/           JS/TS, generic, secrets, config, and supply-chain scanners
tests/                unit and integration tests
```

## Current quality gate

At the time this README was written, the project passes:

```text
21 test files
65 tests
npm run typecheck
npm test
npm run build
npm run check
```

## Roadmap ideas

Potential future improvements:

- More framework-specific rules for Next.js, Express, NestJS, Fastify, React, and serverless handlers.
- More language-aware scanners beyond generic text checks.
- Optional vulnerability database integration.
- Rule documentation generation from the rule catalog.
- Safer AI-generated patch strategies with stronger project-context constraints.
- Contributor-facing rule authoring guide.

## License

Add your chosen open-source license before publishing this repository.

## Security policy

This project is intended for authorized defensive security review only.

Do not use it for exploitation, denial-of-service activity, credential attacks, unauthorized scanning, or other harmful activity.
