import { describe, expect, it } from "vitest";
import { maskSecretValue, maskKnownSecretsInText } from "../../src/core/masking.js";

describe("masking", () => {
  it("masks long secret values while preserving a small prefix and suffix", () => {
    expect(maskSecretValue("sk_live_1234567890abcdef")).toBe("sk_l...[REDACTED]...cdef");
  });

  it("fully masks short secret values", () => {
    expect(maskSecretValue("short")).toBe("[REDACTED]");
  });

  it("masks known secret values inside snippets", () => {
    const masked = maskKnownSecretsInText("const key = 'sk_live_1234567890abcdef';", ["sk_live_1234567890abcdef"]);
    expect(masked).toBe("const key = 'sk_l...[REDACTED]...cdef';");
  });
});
