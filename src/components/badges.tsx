import {
  AlertOctagon,
  AlertTriangle,
  Bug,
  Gauge,
  Info,
  ShieldAlert,
  Sparkles,
  Wrench,
} from "lucide-react";
import type { FindingCategory, FindingStatus, Severity } from "@/types/audit";

const SEVERITY_STYLES: Record<
  Severity,
  { label: string; classes: string; dot: string }
> = {
  critical: {
    label: "Critical",
    classes: "bg-rose-500/12 text-rose-300 border-rose-500/30",
    dot: "bg-rose-400",
  },
  high: {
    label: "High",
    classes: "bg-orange-500/12 text-orange-300 border-orange-500/30",
    dot: "bg-orange-400",
  },
  medium: {
    label: "Medium",
    classes: "bg-amber-500/12 text-amber-300 border-amber-500/30",
    dot: "bg-amber-400",
  },
  low: {
    label: "Low",
    classes: "bg-sky-500/12 text-sky-300 border-sky-500/30",
    dot: "bg-sky-400",
  },
  info: {
    label: "Info",
    classes: "bg-slate-500/15 text-slate-300 border-slate-500/30",
    dot: "bg-slate-400",
  },
};

export function severityDotClass(severity: Severity): string {
  return SEVERITY_STYLES[severity].dot;
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  const s = SEVERITY_STYLES[severity];
  const Icon =
    severity === "critical"
      ? AlertOctagon
      : severity === "high" || severity === "medium"
        ? AlertTriangle
        : Info;

  return (
    <span
      className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[11px] font-medium tracking-wide uppercase ${s.classes}`}
    >
      <Icon className="h-3 w-3" aria-hidden="true" />
      {s.label}
    </span>
  );
}

export function CategoryBadge({ category }: { category: FindingCategory }) {
  const config = {
    security: { label: "Security", icon: ShieldAlert, cls: "text-rose-300" },
    bug: { label: "Bug", icon: Bug, cls: "text-amber-300" },
    quality: { label: "Quality", icon: Wrench, cls: "text-sky-300" },
    performance: { label: "Perf", icon: Gauge, cls: "text-emerald-300" },
  }[category];
  const Icon = config.icon;

  return (
    <span className="inline-flex items-center gap-1 rounded border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-1.5 py-0.5 text-[11px] text-[var(--text-secondary)]">
      <Icon className={`h-3 w-3 ${config.cls}`} aria-hidden="true" />
      {config.label}
    </span>
  );
}

export function StatusPill({ status }: { status: FindingStatus }) {
  if (status === "fixed") {
    return (
      <span className="inline-flex items-center rounded border border-emerald-500/30 bg-emerald-500/12 px-1.5 py-0.5 text-[11px] font-medium text-emerald-300">
        Fixed
      </span>
    );
  }
  if (status === "dismissed") {
    return (
      <span className="inline-flex items-center rounded border border-slate-600/40 bg-slate-700/20 px-1.5 py-0.5 text-[11px] font-medium text-slate-400">
        Dismissed
      </span>
    );
  }
  return null;
}

export function SourceTag({
  source,
}: {
  source: "static" | "gemini" | "ai" | "sca" | "semgrep" | "bandit";
}) {
  if (source === "gemini" || source === "ai") {
    return (
      <span className="inline-flex items-center gap-1 rounded border border-emerald-500/25 bg-emerald-500/10 px-1.5 py-0.5 text-[11px] text-emerald-700 dark:text-emerald-300">
        <Sparkles className="h-2.5 w-2.5" aria-hidden="true" />
        {source === "gemini" ? "Gemini AI" : "AI Review"}
      </span>
    );
  }
  if (source === "semgrep" || source === "bandit") {
    return (
      <span className="inline-flex items-center rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 text-[11px] text-amber-700 dark:text-amber-300">
        {source === "semgrep" ? "Semgrep AST" : "Bandit AST"}
      </span>
    );
  }
  if (source === "sca") {
    return (
      <span className="inline-flex items-center rounded border border-sky-500/30 bg-sky-500/10 px-1.5 py-0.5 text-[11px] text-sky-700 dark:text-sky-300">
        OSV Dependency
      </span>
    );
  }
  return (
    <span className="inline-flex items-center rounded border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-1.5 py-0.5 text-[11px] text-[var(--text-muted)]">
      Static Rule
    </span>
  );
}
