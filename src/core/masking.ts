export function maskSecretValue(value: string): string {
  if (value.length <= 8) {
    return "[REDACTED]";
  }

  return `${value.slice(0, 4)}...[REDACTED]...${value.slice(-4)}`;
}

export function maskKnownSecretsInText(text: string, secrets: string[]): string {
  return secrets.reduce((current, secret) => {
    if (secret.length === 0) return current;
    return current.split(secret).join(maskSecretValue(secret));
  }, text);
}
