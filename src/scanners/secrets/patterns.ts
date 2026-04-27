export interface SecretPattern {
  name: string;
  regex: RegExp;
}

export const secretPatterns: SecretPattern[] = [
  {
    name: "OpenAI API key",
    regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g
  },
  {
    name: "Anthropic API key",
    regex: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g
  },
  {
    name: "Private key block",
    regex: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g
  },
  {
    name: "Generic bearer token assignment",
    regex: /\b(?:api[_-]?key|token|secret|password)\s*=\s*["']?([A-Za-z0-9_./+=-]{16,})["']?/gi
  }
];
