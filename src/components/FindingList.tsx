"use client";

import { CheckCircle2 } from "lucide-react";
import type { Finding } from "@/types/audit";
import { CategoryBadge, SeverityBadge, StatusPill } from "./badges";

interface FindingListProps {
  findings: Finding[];
  selectedFindingId: string | null;
  onSelectFinding: (id: string) => void;
}

export function FindingList({
  findings,
  selectedFindingId,
  onSelectFinding,
}: FindingListProps) {
  return (
    <section
      className="flex flex-col border-r border-[var(--border-subtle)] bg-[var(--bg-canvas)] min-h-0"
      aria-label="Audit findings list"
    >
      <div className="flex items-center justify-between border-b border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-2 text-[11px] font-medium uppercase tracking-wider text-[var(--text-muted)]">
        <span>Findings ({findings.length})</span>
        <span className="normal-case tracking-normal text-[10px]">
          j/k navigate · a apply fix
        </span>
      </div>

      <div className="flex-1 overflow-y-auto divide-y divide-[var(--border-subtle)]/80">
        {findings.length === 0 ? (
          <div className="flex flex-col items-center justify-center p-8 text-center">
            <CheckCircle2 className="h-8 w-8 text-emerald-400 mb-2" />
            <h3 className="text-sm font-medium text-[var(--text-primary)]">
              No matching findings
            </h3>
            <p className="mt-1 text-xs text-[var(--text-muted)] max-w-[240px]">
              Try clearing active filters, selecting another file, or adding a
              Gemini API key for deeper logic review.
            </p>
          </div>
        ) : (
          findings.map((finding) => {
            const active = finding.id === selectedFindingId;
            return (
              <button
                key={finding.id}
                type="button"
                onClick={() => onSelectFinding(finding.id)}
                className={`block w-full px-3 py-3 text-left transition-colors cursor-pointer ${
                  active
                    ? "bg-[var(--bg-elevated)] border-l-2 border-l-emerald-400"
                    : "hover:bg-[var(--bg-surface)] border-l-2 border-l-transparent"
                } ${finding.status === "dismissed" ? "opacity-55" : ""}`}
              >
                <div className="flex flex-wrap items-center gap-1.5 mb-1.5">
                  <SeverityBadge severity={finding.severity} />
                  <CategoryBadge category={finding.category} />
                  <StatusPill status={finding.status} />
                </div>

                <div className="text-xs font-medium text-[var(--text-primary)] leading-snug">
                  {finding.title}
                </div>

                <div className="mt-1.5 flex items-center justify-between gap-2 text-[11px] font-mono text-[var(--text-muted)]">
                  <span className="truncate">
                    {finding.file}:{finding.lineStart}
                  </span>
                  <span className="shrink-0 flex items-center gap-1.5 text-[10px] text-[var(--text-secondary)]">
                    {finding.ruleId && (
                      <span className="text-[var(--text-muted)]">{finding.ruleId}</span>
                    )}
                    {finding.cwe && <span>{finding.cwe}</span>}
                  </span>
                </div>
              </button>
            );
          })
        )}
      </div>
    </section>
  );
}
