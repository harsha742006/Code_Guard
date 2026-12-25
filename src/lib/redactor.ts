import type { ProjectFile } from "@/types/audit";

export interface RedactionResult {
  files: ProjectFile[];
  redactedCount: number;
}

const SECRET_VALUE_PATTERNS: RegExp[] = [
  // Known provider tokens & private keys
  /\b(?:AIza[0-9A-Za-z\-_]{20,}|sk-[A-Za-z0-9\-_]{16,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[0-9A-Za-z\-]{10,}|glpat-[A-Za-z0-9\-_]{20,})\b/g,
  // PEM Private keys
  /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g,
];

const ASSIGNMENT_SECRET_REGEX =
  /((?:api[_-]?key|secret[_-]?key|jwt[_-]?secret|access[_-]?token|refresh[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret|db[_-]?password|passwd|password)\s*[:=]\s*["'`])(?!<|your_|example|change_me|placeholder|\$\{|\[REDACTED)([^"'`\r\n]{6,})(["'`])/gi;

const ENV_LINE_REGEX =
  /^(\s*(?:export\s+)?[A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|PWD|DSN|URI|CREDENTIAL)\s*=\s*)(.+)$/gm;

// Catch unusually named high-entropy quoted secrets (length >= 24, no spaces/slashes)
const QUOTED_HIGH_ENTROPY_REGEX = /(["'`])([A-Za-z0-9+/=_\-]{24,128})\1/g;

function shannonEntropy(str: string): number {
  const freq = new Map<string, number>();
  for (const ch of str) {
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / str.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function looksLikeHighEntropySecret(value: string): boolean {
  if (
    value.includes("[REDACTED") ||
    value.includes("http") ||
    value.includes("__") ||
    /^[a-f0-9]+$/i.test(value) === false && !/[A-Z]/.test(value)
  ) {
    return false;
  }
  // Must mix character classes or be long hex/base64 with high entropy
  const classes =
    (/[a-z]/.test(value) ? 1 : 0) +
    (/[A-Z]/.test(value) ? 1 : 0) +
    (/[0-9]/.test(value) ? 1 : 0);
  if (classes < 2) return false;
  return shannonEntropy(value) >= 4.05;
}

/**
 * Redacts hardcoded secrets, tokens, private keys, .env values, and
 * unusually named high-entropy literals before sending code to external AI providers.
 */
export function redactSecretsInText(
  text: string,
  isEnvFile = false
): { content: string; count: number } {
  let count = 0;
  let result = text;

  for (const pattern of SECRET_VALUE_PATTERNS) {
    result = result.replace(pattern, () => {
      count++;
      return "[REDACTED_SECRET]";
    });
  }

  result = result.replace(
    ASSIGNMENT_SECRET_REGEX,
    (_m, prefix: string, _secret: string, suffix: string) => {
      count++;
      return `${prefix}[REDACTED_SECRET]${suffix}`;
    }
  );

  if (isEnvFile) {
    result = result.replace(ENV_LINE_REGEX, (_m, prefix: string, val: string) => {
      const trimmed = val.trim();
      if (
        !trimmed ||
        trimmed.startsWith("#") ||
        trimmed.includes("[REDACTED_SECRET]") ||
        /^(your_|example|change_me|<)/i.test(trimmed)
      ) {
        return `${prefix}${val}`;
      }
      count++;
      return `${prefix}[REDACTED_SECRET]`;
    });
  }

  result = result.replace(
    QUOTED_HIGH_ENTROPY_REGEX,
    (full, quote: string, val: string) => {
      if (!looksLikeHighEntropySecret(val)) return full;
      count++;
      return `${quote}[REDACTED_SECRET]${quote}`;
    }
  );

  return { content: result, count };
}

export function redactFilesForAi(files: ProjectFile[]): RedactionResult {
  let total = 0;
  const redactedFiles = files.map((file) => {
    const isEnv = file.language === "Env" || file.path.toLowerCase().includes(".env");
    const { content, count } = redactSecretsInText(file.content, isEnv);
    total += count;
    return count > 0 ? { ...file, content } : file;
  });

  return {
    files: redactedFiles,
    redactedCount: total,
  };
}
