"use client";

import { useEffect, useRef, useState } from "react";
import { Download, GitCompare, History, Trash2, Upload, X } from "lucide-react";
import type { AuditReport, SavedReportMeta } from "@/types/audit";
import { compareAuditReports, type ScanComparison } from "@/lib/scan-diff";
import { triggerFileDownload } from "@/lib/report-export";

interface HistoryModalProps {
  isOpen: boolean;
  items: SavedReportMeta[];
  currentReport: AuditReport | null;
  onSelect: (item: SavedReportMeta) => void;
  onDeleteItem: (id: string) => void;
  onImportItems: (imported: SavedReportMeta[]) => void;
  onClear: () => void;
  onClose: () => void;
}

export function HistoryModal({
  isOpen,
  items,
  currentReport,
  onSelect,
  onDeleteItem,
  onImportItems,
  onClear,
  onClose,
}: HistoryModalProps) {
  const [comparison, setComparison] = useState<ScanComparison | null>(null);
  const importRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!isOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [isOpen, onClose]);

  if (!isOpen) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-xs"
      role="dialog"
      aria-modal="true"
      aria-labelledby="history-title"
    >
      <div className="w-full max-w-xl rounded-lg border border-[var(--border-strong)] bg-[var(--bg-surface)] shadow-2xl overflow-hidden">
        <div className="flex items-center justify-between border-b border-[var(--border-subtle)] px-5 py-3.5">
          <div className="flex items-center gap-2">
            <History className="h-4 w-4 text-emerald-500" />
            <h2
              id="history-title"
              className="text-sm font-semibold text-[var(--text-primary)]"
            >
              Recent Audits (IndexedDB)
            </h2>
          </div>
          <div className="flex items-center gap-1.5">
            <input
              ref={importRef}
              type="file"
              accept=".json,application/json"
              className="sr-only"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (!file) return;
                file.text().then((txt) => {
                  try {
                    const parsed = JSON.parse(txt) as SavedReportMeta[];
                    if (Array.isArray(parsed)) {
                      onImportItems(parsed.filter((p) => p && p.id && p.report));
                    }
                  } catch {
                    // Ignore malformed backup
                  }
                });
                e.target.value = "";
              }}
            />
            <button
              type="button"
              onClick={() => importRef.current?.click()}
              className="inline-flex items-center gap-1 rounded px-2 py-1 text-[11px] text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] cursor-pointer"
              title="Import saved audits JSON backup"
            >
              <Upload className="h-3 w-3" />
              Import
            </button>
            {items.length > 0 && (
              <>
                <button
                  type="button"
                  onClick={() =>
                    triggerFileDownload(
                      JSON.stringify(items, null, 2),
                      "codeguard-history-backup.json",
                      "application/json"
                    )
                  }
                  className="inline-flex items-center gap-1 rounded px-2 py-1 text-[11px] text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] cursor-pointer"
                  title="Export all saved audits to JSON backup"
                >
                  <Download className="h-3 w-3" />
                  Export
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setComparison(null);
                    onClear();
                  }}
                  className="inline-flex items-center gap-1 rounded px-2 py-1 text-[11px] text-rose-600 dark:text-rose-400 hover:bg-rose-500/12 cursor-pointer"
                >
                  <Trash2 className="h-3 w-3" />
                  Clear
                </button>
              </>
            )}
            <button
              type="button"
              onClick={onClose}
              aria-label="Close history"
              className="rounded p-1 text-[var(--text-muted)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)] cursor-pointer"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>

        <div className="max-h-[460px] overflow-y-auto p-4 space-y-2">
          {comparison && (
            <div className="mb-3 rounded-md border border-emerald-500/30 bg-[var(--diff-add-bg)] p-3 text-xs space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-[var(--text-primary)]">
                  Compare vs. <span className="font-mono">{comparison.baselineName}</span>
                </span>
                <button
                  type="button"
                  onClick={() => setComparison(null)}
                  className="text-[11px] text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
                >
                  Dismiss
                </button>
              </div>
              <div className="flex flex-wrap items-center gap-3 font-mono text-[11px]">
                <span>
                  Grade: <strong>{comparison.gradeFrom} → {comparison.gradeTo}</strong>
                </span>
                <span
                  className={
                    comparison.scoreDelta >= 0
                      ? "text-emerald-700 dark:text-emerald-400 font-semibold"
                      : "text-rose-700 dark:text-rose-400 font-semibold"
                  }
                >
                  Score: {comparison.scoreDelta >= 0 ? "+" : ""}
                  {comparison.scoreDelta}
                </span>
                <span className="text-emerald-700 dark:text-emerald-400">
                  Resolved: {comparison.resolved.length}
                </span>
                <span className="text-rose-700 dark:text-rose-400">
                  New: {comparison.introduced.length}
                </span>
                <span className="text-[var(--text-muted)]">
                  Still Open: {comparison.persisting.length}
                </span>
              </div>
            </div>
          )}

          {items.length === 0 ? (
            <p className="py-10 text-center text-xs text-[var(--text-muted)]">
              No saved audits yet. Scan a ZIP, GitHub URL, or PR diff.
            </p>
          ) : (
            items.map((item) => (
              <div
                key={item.id}
                className="flex items-center justify-between gap-2 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3 py-2.5 hover:border-emerald-500/40 transition-colors"
              >
                <button
                  type="button"
                  onClick={() => {
                    onSelect(item);
                    onClose();
                  }}
                  className="flex flex-1 items-center justify-between gap-3 text-left min-w-0 cursor-pointer"
                >
                  <div className="min-w-0">
                    <div className="font-mono text-xs font-medium text-[var(--text-primary)] truncate">
                      {item.projectName}
                    </div>
                    <div className="mt-0.5 text-[11px] text-[var(--text-muted)]">
                      {new Date(item.timestamp).toLocaleString()} ·{" "}
                      {item.filesScanned} files · {item.totalFindings} findings
                      {item.files && item.files.length > 0 ? " · Cached" : ""}
                    </div>
                  </div>
                  <div className="shrink-0 text-right">
                    <span
                      className={`inline-block rounded border px-2 py-0.5 font-mono text-xs font-bold ${
                        item.scores.grade === "A+" || item.scores.grade === "A"
                          ? "border-emerald-500/35 bg-emerald-500/12 text-emerald-600 dark:text-emerald-400"
                          : item.scores.grade === "B"
                            ? "border-sky-500/35 bg-sky-500/12 text-sky-600 dark:text-sky-400"
                            : item.scores.grade === "C"
                              ? "border-amber-500/35 bg-amber-500/12 text-amber-600 dark:text-amber-400"
                              : "border-rose-500/35 bg-rose-500/12 text-rose-600 dark:text-rose-400"
                      }`}
                    >
                      {item.scores.grade}
                    </span>
                    <div className="mt-0.5 text-[10px] text-[var(--text-muted)]">
                      {item.scores.overall}/100
                    </div>
                  </div>
                </button>

                <div className="flex items-center gap-1 shrink-0">
                  {currentReport && currentReport.id !== item.id && (
                    <button
                      type="button"
                      onClick={() =>
                        setComparison(compareAuditReports(item.report, currentReport))
                      }
                      title="Compare with current open scan"
                      aria-label={`Compare ${item.projectName} with current scan`}
                      className="rounded p-1.5 text-[var(--text-muted)] hover:bg-[var(--bg-hover)] hover:text-emerald-500 cursor-pointer"
                    >
                      <GitCompare className="h-3.5 w-3.5" />
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => onDeleteItem(item.id)}
                    aria-label={`Delete ${item.projectName}`}
                    className="rounded p-1.5 text-[var(--text-muted)] hover:bg-rose-500/12 hover:text-rose-500 cursor-pointer"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
