"use client";

import {
  AlertTriangle,
  CheckCheck,
  Info,
  RefreshCw,
  Search,
  Shield,
} from "lucide-react";
import type {
  AuditReport,
  FindingCategory,
  Severity,
} from "@/types/audit";

interface SummaryStripProps {
  report: AuditReport;
  fixedCount: number;
  canVerifyFixes: boolean;
  selectedSeverity: Severity | "all";
  selectedCategory: FindingCategory | "all";
  searchQuery: string;
  onSeverityChange: (s: Severity | "all") => void;
  onCategoryChange: (c: FindingCategory | "all") => void;
  onSearchChange: (q: string) => void;
  onOpenSettings: () => void;
  onApplyAllStatic: () => void;
  onVerifyFixes: () => void;
  applicableCount: number;
}

function gradeColor(grade: string): string {
  if (grade === "A+" || grade === "A") return "text-emerald-400 border-emerald-500/35 bg-emerald-500/12";
  if (grade === "B") return "text-sky-400 border-sky-500/35 bg-sky-500/12";
  if (grade === "C") return "text-amber-400 border-amber-500/35 bg-amber-500/12";
  return "text-rose-400 border-rose-500/35 bg-rose-500/12";
}

export function SummaryStrip({
  report,
  fixedCount,
  canVerifyFixes,
  selectedSeverity,
  selectedCategory,
  searchQuery,
  onSeverityChange,
  onCategoryChange,
  onSearchChange,
  onOpenSettings,
  onApplyAllStatic,
  onVerifyFixes,
  applicableCount,
}: SummaryStripProps) {
  return (
    <section className="border-b border-[var(--border-subtle)] bg-[var(--bg-surface)]">
      <div className="mx-auto max-w-[1600px] px-4 py-3.5 space-y-3">
        {report.aiNotice && (
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-500/25 bg-amber-500/8 px-3 py-2 text-xs text-amber-300">
            <span className="inline-flex items-center gap-2">
              <Info className="h-3.5 w-3.5 text-amber-400 shrink-0" />
              {report.aiNotice}
            </span>
            <button
              type="button"
              onClick={onOpenSettings}
              className="font-medium underline underline-offset-2 hover:opacity-80 cursor-pointer"
            >
              Open Settings
            </button>
          </div>
        )}

        {/* Metrics row */}
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex flex-wrap items-center gap-4">
            <div className="flex items-center gap-3">
              <div
                className={`flex h-11 w-11 items-center justify-center rounded-lg border font-mono text-lg font-bold ${gradeColor(
                  report.scores.grade
                )}`}
                aria-label={`Overall grade ${report.scores.grade}`}
              >
                {report.scores.grade}
              </div>
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <h1 className="text-sm font-semibold text-[var(--text-primary)] font-mono">
                    {report.projectName}
                  </h1>
                  <span className="rounded border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-1.5 py-0.5 text-[10px] text-[var(--text-muted)]">
                    {report.mode !== "static-only"
                      ? `Static + ${report.modelUsed ?? "AI"}`
                      : "Static Rules"}
                  </span>
                  {(report.localScannersUsed?.length ?? 0) > 0 && (
                    <span className="rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 text-[10px] font-mono text-amber-700 dark:text-amber-300">
                      AST: {report.localScannersUsed?.join("+")}
                    </span>
                  )}
                  {(report.aiFilesCovered ?? 0) > 0 && (
                    <span className="rounded border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-1.5 py-0.5 text-[10px] font-mono text-[var(--text-secondary)]">
                      AI: {report.aiFilesCovered}/{report.filesScanned} files
                    </span>
                  )}
                  {(report.redactedSecretsCount ?? 0) > 0 && (
                    <span
                      className="inline-flex items-center gap-1 rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 text-[10px] text-emerald-400"
                      title="Secrets redacted before external AI calls"
                    >
                      <Shield className="h-2.5 w-2.5" />
                      {report.redactedSecretsCount} redacted
                    </span>
                  )}
                </div>
                <p className="text-[11px] text-[var(--text-muted)]">
                  {report.filesScanned} files · {report.totalLines.toLocaleString()} lines ·{" "}
                  {(report.durationMs / 1000).toFixed(1)}s
                  {(report.scaPackagesChecked ?? 0) > 0
                    ? ` · ${report.scaPackagesChecked} pkgs checked`
                    : ""}
                  {fixedCount > 0 ? ` · ${fixedCount} fixed` : ""}
                </p>
              </div>
            </div>

            <div className="hidden lg:flex items-center gap-4 border-l border-[var(--border-subtle)] pl-4 text-xs">
              <div>
                <span className="text-[var(--text-muted)] block text-[10px] uppercase tracking-wider">
                  Security
                </span>
                <span className="font-mono font-semibold text-[var(--text-primary)]">
                  {report.scores.security}/100
                </span>
              </div>
              <div>
                <span className="text-[var(--text-muted)] block text-[10px] uppercase tracking-wider">
                  Quality
                </span>
                <span className="font-mono font-semibold text-[var(--text-primary)]">
                  {report.scores.quality}/100
                </span>
              </div>
              <div>
                <span className="text-[var(--text-muted)] block text-[10px] uppercase tracking-wider">
                  Overall
                </span>
                <span className="font-mono font-semibold text-[var(--text-primary)]">
                  {report.scores.overall}/100
                </span>
              </div>
            </div>
          </div>

          {/* Severity quick pills */}
          <div className="flex flex-wrap items-center gap-1.5">
            {(
              [
                ["all", "All", report.findings.filter((f) => f.status !== "dismissed").length, "text-[var(--text-primary)]"],
                ["critical", "Critical", report.counts.critical, "text-rose-400"],
                ["high", "High", report.counts.high, "text-orange-400"],
                ["medium", "Medium", report.counts.medium, "text-amber-400"],
                ["low", "Low", report.counts.low, "text-sky-400"],
                ["info", "Info", report.counts.info, "text-slate-400"],
              ] as const
            ).map(([sev, label, count, color]) => (
              <button
                key={sev}
                type="button"
                onClick={() => onSeverityChange(sev)}
                className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-1 text-xs transition-colors cursor-pointer ${
                  selectedSeverity === sev
                    ? "border-emerald-500/45 bg-emerald-500/12 text-[var(--text-primary)] font-medium"
                    : "border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-[var(--text-secondary)] hover:border-[var(--border-strong)]"
                }`}
              >
                <span className={color}>{label}</span>
                <span className="font-mono text-[11px] text-[var(--text-muted)]">
                  {count}
                </span>
              </button>
            ))}
          </div>
        </div>

        {/* Filters & bulk actions */}
        <div className="flex flex-wrap items-center justify-between gap-2.5 pt-1 border-t border-[var(--border-subtle)]/70">
          <div className="flex flex-wrap items-center gap-1.5">
            {(
              [
                ["all", "All categories"],
                ["security", "Security"],
                ["bug", "Bugs"],
                ["quality", "Quality"],
                ["performance", "Performance"],
              ] as const
            ).map(([cat, label]) => (
              <button
                key={cat}
                type="button"
                onClick={() => onCategoryChange(cat)}
                className={`rounded-md px-2 py-1 text-[11px] transition-colors cursor-pointer ${
                  selectedCategory === cat
                    ? "bg-[var(--bg-hover)] text-[var(--text-primary)] font-medium"
                    : "text-[var(--text-muted)] hover:text-[var(--text-secondary)]"
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search
                className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-muted)]"
                aria-hidden="true"
              />
              <input
                type="search"
                value={searchQuery}
                onChange={(e) => onSearchChange(e.target.value)}
                placeholder="Search file, CWE, title..."
                aria-label="Search findings"
                className="w-44 sm:w-56 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-canvas)] py-1 pl-8 pr-2.5 text-xs text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-emerald-500/50 focus:outline-none"
              />
            </div>

            {fixedCount > 0 && canVerifyFixes && (
              <button
                type="button"
                onClick={onVerifyFixes}
                className="inline-flex items-center gap-1.5 rounded-md border border-sky-500/35 bg-sky-500/12 px-2.5 py-1 text-xs font-medium text-sky-400 hover:bg-sky-500/20 transition-colors cursor-pointer"
                title="Re-scan patched virtual files to verify fixes"
              >
                <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                Verify Fixes
              </button>
            )}

            {applicableCount > 0 && (
              <button
                type="button"
                onClick={onApplyAllStatic}
                className="inline-flex items-center gap-1.5 rounded-md border border-emerald-500/35 bg-emerald-500/12 px-2.5 py-1 text-xs font-medium text-emerald-400 hover:bg-emerald-500/20 transition-colors cursor-pointer"
                title="Apply all open suggested fixes bottom-up"
              >
                <CheckCheck className="h-3.5 w-3.5" aria-hidden="true" />
                Apply All Fixes ({applicableCount})
              </button>
            )}
          </div>
        </div>

        {report.warnings && report.warnings.length > 0 && (
          <div className="rounded-md border border-amber-500/25 bg-amber-500/8 px-3 py-2 text-[11px] text-amber-700 dark:text-amber-300">
            <strong>Archive notices ({report.warnings.length}):</strong>{" "}
            {report.warnings.slice(0, 3).join(" · ")}
            {report.warnings.length > 3 ? ` · +${report.warnings.length - 3} more` : ""}
          </div>
        )}

        {report.summary && (
          <div className="flex items-start gap-2 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3 py-2 text-xs text-[var(--text-secondary)]">
            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
            <p className="leading-5">{report.summary}</p>
          </div>
        )}
      </div>
    </section>
  );
}
