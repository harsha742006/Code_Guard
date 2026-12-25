import { execFile } from "node:child_process";
import { mkdtemp, mkdir, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import type { Finding, ProjectFile, Severity } from "@/types/audit";
import { sanitizeZipPath } from "@/lib/zip-handler";

const execFileAsync = promisify(execFile);

export interface LocalScannerAvailability {
  semgrep: boolean;
  bandit: boolean;
}

async function hasBinary(cmd: string): Promise<boolean> {
  try {
    await execFileAsync(cmd, ["--version"], {
      timeout: 3000,
      windowsHide: true,
    });
    return true;
  } catch {
    return false;
  }
}

export async function detectLocalScanners(): Promise<LocalScannerAvailability> {
  const [semgrep, bandit] = await Promise.all([
    hasBinary("semgrep"),
    hasBinary("bandit"),
  ]);
  return { semgrep, bandit };
}

function mapSemgrepSeverity(raw?: string): Severity {
  const s = (raw ?? "").toUpperCase();
  if (s === "ERROR") return "high";
  if (s === "WARNING") return "medium";
  return "low";
}

function mapBanditSeverity(raw?: string): Severity {
  const s = (raw ?? "").toUpperCase();
  if (s === "HIGH") return "high";
  if (s === "MEDIUM") return "medium";
  return "low";
}

/**
 * Safely runs installed local AST static analyzers (Semgrep, Bandit) against an isolated
 * temp copy of the uploaded source files. Never executes uploaded code.
 */
export async function runLocalScanners(
  files: ProjectFile[]
): Promise<{ findings: Finding[]; used: string[] }> {
  const avail = await detectLocalScanners();
  if (!avail.semgrep && !avail.bandit) {
    return { findings: [], used: [] };
  }

  const tmpRoot = await mkdtemp(path.join(os.tmpdir(), "codeguard-scan-"));
  const findings: Finding[] = [];
  const used: string[] = [];
  let counter = 1;

  try {
    // Write sanitized files strictly inside tmpRoot
    for (const file of files) {
      const safeRel = sanitizeZipPath(file.path);
      if (!safeRel) continue;
      const absTarget = path.resolve(tmpRoot, safeRel);
      if (!absTarget.startsWith(tmpRoot + path.sep)) continue;
      await mkdir(path.dirname(absTarget), { recursive: true });
      await writeFile(absTarget, file.content, "utf8");
    }

    if (avail.semgrep) {
      try {
        const { stdout } = await execFileAsync(
          "semgrep",
          ["scan", "--config", "auto", "--json", "--quiet", tmpRoot],
          { timeout: 25_000, maxBuffer: 8 * 1024 * 1024, windowsHide: true }
        );
        used.push("semgrep");
        const parsed = JSON.parse(stdout) as {
          results?: {
            check_id?: string;
            path?: string;
            start?: { line?: number };
            end?: { line?: number };
            extra?: {
              message?: string;
              severity?: string;
              lines?: string;
              metadata?: { cwe?: string[] | string; owasp?: string[] | string };
            };
          }[];
        };
        for (const r of parsed.results ?? []) {
          const relPath = r.path
            ? path.relative(tmpRoot, r.path).replace(/\\/g, "/")
            : "";
          if (!relPath) continue;
          const cweRaw = r.extra?.metadata?.cwe;
          const owaspRaw = r.extra?.metadata?.owasp;
          findings.push({
            id: `semgrep-${counter++}`,
            title: r.check_id?.split(".").pop() || "Semgrep finding",
            category: "security",
            severity: mapSemgrepSeverity(r.extra?.severity),
            source: "semgrep",
            ruleId: r.check_id,
            cwe: Array.isArray(cweRaw) ? cweRaw[0] : cweRaw,
            owasp: Array.isArray(owaspRaw) ? owaspRaw[0] : owaspRaw,
            file: relPath,
            lineStart: Math.max(1, r.start?.line ?? 1),
            lineEnd: Math.max(1, r.end?.line ?? r.start?.line ?? 1),
            description: r.extra?.message ?? "Flagged by local Semgrep AST analysis.",
            attackerView:
              "Detected by Semgrep AST/pattern security rule indicating a potential weakness.",
            impact: "Potential security or reliability vulnerability.",
            fixSummary: "Review the Semgrep finding and apply the recommended remediation.",
            originalCode: r.extra?.lines ?? "",
            fixedCode: "",
            status: "open",
          });
        }
      } catch {
        // Semgrep exited non-zero or timed out
      }
    }

    const hasPython = files.some((f) => f.language === "Python");
    if (avail.bandit && hasPython) {
      try {
        const { stdout } = await execFileAsync(
          "bandit",
          ["-r", tmpRoot, "-f", "json", "-q"],
          { timeout: 20_000, maxBuffer: 6 * 1024 * 1024, windowsHide: true }
        );
        used.push("bandit");
        const parsed = JSON.parse(stdout) as {
          results?: {
            test_id?: string;
            test_name?: string;
            filename?: string;
            line_number?: number;
            issue_severity?: string;
            issue_text?: string;
            issue_cwe?: { id?: number };
            code?: string;
          }[];
        };
        for (const r of parsed.results ?? []) {
          const relPath = r.filename
            ? path.relative(tmpRoot, r.filename).replace(/\\/g, "/")
            : "";
          if (!relPath) continue;
          findings.push({
            id: `bandit-${counter++}`,
            title: r.test_name?.replace(/_/g, " ") || "Bandit Python finding",
            category: "security",
            severity: mapBanditSeverity(r.issue_severity),
            source: "bandit",
            ruleId: r.test_id,
            cwe: r.issue_cwe?.id ? `CWE-${r.issue_cwe.id}` : undefined,
            owasp: "OWASP Python Security",
            file: relPath,
            lineStart: Math.max(1, r.line_number ?? 1),
            lineEnd: Math.max(1, r.line_number ?? 1),
            description: r.issue_text ?? "Flagged by local Bandit AST analyzer.",
            attackerView:
              "Detected by Bandit Python AST inspection indicating an unsafe pattern.",
            impact: "Potential security flaw in Python code.",
            fixSummary: "Remediate the unsafe Python construct highlighted by Bandit.",
            originalCode: r.code ?? "",
            fixedCode: "",
            status: "open",
          });
        }
      } catch {
        // Bandit returns exit code 1 when issues are found — parse stdout if present
      }
    }
  } finally {
    await rm(tmpRoot, { recursive: true, force: true }).catch(() => {});
  }

  return { findings, used };
}
