import type { Finding, ProjectFile, Severity } from "@/types/audit";
import { sanitizeZipPath } from "@/lib/zip-handler";

export interface LocalScannerAvailability {
  semgrep: boolean;
  bandit: boolean;
}

function isWorkersLikeRuntime(): boolean {
  const ua = (globalThis as { navigator?: { userAgent?: string } }).navigator?.userAgent ?? "";
  if (ua.includes("Cloudflare-Workers")) return true;
  if (typeof process === "undefined" || !process.versions?.node) return true;
  return false;
}

async function loadNodeModules() {
  if (isWorkersLikeRuntime()) return null;
  try {
    // Dynamic runtime-only specifiers keep edge bundlers (Cloudflare Workers/vinext) clean
    const cpName = "node:" + "child_process";
    const fsName = "node:" + "fs/promises";
    const osName = "node:" + "os";
    const pathName = "node:" + "path";
    const utilName = "node:" + "util";
    const [cp, fsMod, osMod, pathMod, utilMod] = await Promise.all([
      import(/* @vite-ignore */ cpName),
      import(/* @vite-ignore */ fsName),
      import(/* @vite-ignore */ osName),
      import(/* @vite-ignore */ pathName),
      import(/* @vite-ignore */ utilName),
    ]);
    return {
      execFileAsync: utilMod.promisify(cp.execFile) as (
        cmd: string,
        args: string[],
        opts?: Record<string, unknown>
      ) => Promise<{ stdout: string; stderr: string }>,
      mkdtemp: fsMod.mkdtemp as (prefix: string) => Promise<string>,
      mkdir: fsMod.mkdir as (p: string, opts?: { recursive?: boolean }) => Promise<void>,
      rm: fsMod.rm as (p: string, opts?: { recursive?: boolean; force?: boolean }) => Promise<void>,
      writeFile: fsMod.writeFile as (p: string, data: string, enc: string) => Promise<void>,
      tmpdir: osMod.tmpdir as () => string,
      path: pathMod as typeof import("node:path"),
    };
  } catch {
    return null;
  }
}

async function hasBinary(
  execFileAsync: (
    cmd: string,
    args: string[],
    opts?: Record<string, unknown>
  ) => Promise<{ stdout: string; stderr: string }>,
  cmd: string
): Promise<boolean> {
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
  const mods = await loadNodeModules();
  if (!mods) return { semgrep: false, bandit: false };

  const [semgrep, bandit] = await Promise.all([
    hasBinary(mods.execFileAsync, "semgrep"),
    hasBinary(mods.execFileAsync, "bandit"),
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
 * temp copy of the uploaded source files in standard Node.js runtimes.
 * On Cloudflare Workers / edge runtimes this safely returns no-op results.
 */
export async function runLocalScanners(
  files: ProjectFile[]
): Promise<{ findings: Finding[]; used: string[] }> {
  const mods = await loadNodeModules();
  if (!mods) return { findings: [], used: [] };

  const [hasSemgrep, hasBandit] = await Promise.all([
    hasBinary(mods.execFileAsync, "semgrep"),
    hasBinary(mods.execFileAsync, "bandit"),
  ]);
  if (!hasSemgrep && !hasBandit) {
    return { findings: [], used: [] };
  }

  const tmpRoot = await mods.mkdtemp(mods.path.join(mods.tmpdir(), "codeguard-scan-"));
  const findings: Finding[] = [];
  const used: string[] = [];
  let counter = 1;

  try {
    for (const file of files) {
      const safeRel = sanitizeZipPath(file.path);
      if (!safeRel) continue;
      const absTarget = mods.path.resolve(tmpRoot, safeRel);
      if (!absTarget.startsWith(tmpRoot + mods.path.sep)) continue;
      await mods.mkdir(mods.path.dirname(absTarget), { recursive: true });
      await mods.writeFile(absTarget, file.content, "utf8");
    }

    if (hasSemgrep) {
      try {
        const { stdout } = await mods.execFileAsync(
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
            ? mods.path.relative(tmpRoot, r.path).replace(/\\/g, "/")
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
    if (hasBandit && hasPython) {
      try {
        const { stdout } = await mods.execFileAsync(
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
            ? mods.path.relative(tmpRoot, r.filename).replace(/\\/g, "/")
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
        // Bandit returns exit code 1 when issues are found
      }
    }
  } finally {
    await mods.rm(tmpRoot, { recursive: true, force: true }).catch(() => {});
  }

  return { findings, used };
}
