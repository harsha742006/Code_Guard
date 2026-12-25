"use client";

import { useMemo, useState } from "react";
import {
  CheckCircle2,
  Edit3,
  EyeOff,
  FileCode2,
  FlaskConical,
  Loader2,
  MessageSquare,
  RotateCcw,
  Send,
  ShieldAlert,
  Undo2,
} from "lucide-react";
import type { Finding, ProjectFile, UserSettings } from "@/types/audit";
import { analyzeAttackSurface } from "@/lib/attack-surface";
import {
  CategoryBadge,
  SeverityBadge,
  SourceTag,
  StatusPill,
} from "./badges";
import { DiffViewer } from "./DiffViewer";
import { CodeViewer } from "./CodeViewer";

interface FindingInspectorProps {
  finding: Finding | null;
  activeFile: ProjectFile | null;
  allFiles: ProjectFile[];
  allFindings: Finding[];
  viewTab: "finding" | "file" | "architecture";
  architectureNotes: string[];
  patchMessage: string | null;
  settings: UserSettings;
  hasAiKey: boolean;
  onChangeTab: (tab: "finding" | "file" | "architecture") => void;
  onApplyFix: (finding: Finding, customFixedCode?: string) => void;
  onRevertFix: (finding: Finding) => void;
  onToggleDismiss: (finding: Finding) => void;
  onSelectFinding: (id: string) => void;
}

export function FindingInspector({
  finding,
  activeFile,
  allFiles,
  allFindings,
  viewTab,
  architectureNotes,
  patchMessage,
  settings,
  hasAiKey,
  onChangeTab,
  onApplyFix,
  onRevertFix,
  onToggleDismiss,
  onSelectFinding,
}: FindingInspectorProps) {
  const [editingFix, setEditingFix] = useState(false);
  const [editedCode, setEditedCode] = useState(finding?.fixedCode ?? "");
  const [question, setQuestion] = useState("");
  const [asking, setAsking] = useState(false);
  const [qaAnswer, setQaAnswer] = useState<string | null>(null);
  const [qaMode, setQaMode] = useState<"qa" | "test">("qa");
  const [qaError, setQaError] = useState<string | null>(null);

  const surfaceNodes = useMemo(
    () => analyzeAttackSurface(allFiles, allFindings),
    [allFiles, allFindings]
  );

  const fileWalkthrough = useMemo(() => {
    const counts = new Map<string, { open: number; fixed: number; crit: number }>();
    for (const f of allFindings) {
      if (f.status === "dismissed") continue;
      const cur = counts.get(f.file) ?? { open: 0, fixed: 0, crit: 0 };
      if (f.status === "fixed") cur.fixed++;
      else {
        cur.open++;
        if (f.severity === "critical" || f.severity === "high") cur.crit++;
      }
      counts.set(f.file, cur);
    }
    return allFiles.map((file) => ({
      file,
      stats: counts.get(file.path) ?? { open: 0, fixed: 0, crit: 0 },
    }));
  }, [allFiles, allFindings]);

  const sendAskRequest = async (mode: "qa" | "test", promptText: string) => {
    if (!finding) return;
    setAsking(true);
    setQaMode(mode);
    setQaError(null);
    try {
      const headers: Record<string, string> = {
        "Content-Type": "application/json",
      };
      if (settings.apiKey.trim().length > 8) {
        headers["x-ai-api-key"] = settings.apiKey.trim();
      }
      const res = await fetch("/api/ask", {
        method: "POST",
        headers,
        body: JSON.stringify({
          finding,
          mode,
          fileContent: activeFile?.content ?? "",
          question: promptText,
          provider: settings.provider,
          model: settings.model,
          ollamaUrl: settings.ollamaUrl,
        }),
      });
      const data = (await res.json()) as { answer?: string; error?: string };
      if (!res.ok) throw new Error(data.error || "Request failed.");
      setQaAnswer(data.answer ?? "");
    } catch (err) {
      setQaError(err instanceof Error ? err.message : "Failed to reach AI.");
    } finally {
      setAsking(false);
    }
  };

  const handleAsk = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!question.trim()) return;
    await sendAskRequest("qa", question.trim());
  };

  return (
    <section
      className="flex flex-col bg-[var(--bg-canvas)] min-h-0 overflow-hidden"
      aria-label="Finding inspector and diff viewer"
    >
      {/* Inspector tabs */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-1.5">
        <div className="flex items-center gap-1" role="tablist">
          {(
            [
              ["finding", "Finding & Diff"],
              ["file", "Source"],
              ["architecture", "Walkthrough & Surface"],
            ] as const
          ).map(([tabId, label]) => (
            <button
              key={tabId}
              type="button"
              role="tab"
              aria-selected={viewTab === tabId}
              onClick={() => onChangeTab(tabId)}
              className={`rounded-md px-2.5 py-1 text-xs transition-colors cursor-pointer whitespace-nowrap ${
                viewTab === tabId
                  ? "bg-[var(--bg-hover)] text-[var(--text-primary)] font-medium"
                  : "text-[var(--text-muted)] hover:text-[var(--text-secondary)]"
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        {patchMessage && (
          <span className="text-[11px] font-medium text-emerald-600 dark:text-emerald-400">
            {patchMessage}
          </span>
        )}
      </div>

      <div className="flex-1 overflow-y-auto p-4">
        {viewTab === "architecture" && (
          <div className="max-w-4xl space-y-6">
            <div>
              <h2 className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)] mb-2.5">
                Hardening &amp; Architecture Notes
              </h2>
              <ul className="divide-y divide-[var(--border-subtle)] rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)]">
                {architectureNotes.map((note, idx) => (
                  <li
                    key={idx}
                    className="flex items-start gap-2.5 px-3.5 py-2.5 text-xs leading-5 text-[var(--text-secondary)]"
                  >
                    <span className="font-mono text-[11px] text-[var(--text-muted)] shrink-0">
                      0{idx + 1}
                    </span>
                    <span>{note}</span>
                  </li>
                ))}
              </ul>
            </div>

            {surfaceNodes.length > 0 && (
              <div>
                <h2 className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)] mb-2.5">
                  Attack Surface Map
                </h2>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  {surfaceNodes.map((node) => (
                    <div
                      key={node.id}
                      className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-3"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs font-medium text-[var(--text-primary)]">
                          {node.label}
                        </span>
                        <span
                          className={`font-mono text-[10px] px-1.5 py-0.5 rounded border ${
                            node.criticalCount > 0
                              ? "border-rose-500/35 bg-[var(--diff-rem-bg)] text-rose-700 dark:text-rose-300"
                              : node.highCount > 0
                                ? "border-orange-500/35 bg-orange-500/10 text-orange-700 dark:text-orange-300"
                                : "border-[var(--border-subtle)] text-[var(--text-muted)]"
                          }`}
                        >
                          {node.totalFindings} open
                        </span>
                      </div>
                      <p className="mt-1 text-[11px] text-[var(--text-muted)]">
                        {node.description}
                      </p>
                      <div className="mt-2 flex flex-wrap gap-1">
                        {node.files.slice(0, 4).map((fp) => (
                          <span
                            key={fp}
                            className="rounded bg-[var(--bg-canvas)] border border-[var(--border-subtle)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--text-secondary)]"
                          >
                            {fp}
                          </span>
                        ))}
                        {node.files.length > 4 && (
                          <span className="text-[10px] text-[var(--text-muted)] self-center">
                            +{node.files.length - 4} more
                          </span>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {fileWalkthrough.length > 0 && (
              <div>
                <h2 className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)] mb-2.5">
                  File Walkthrough
                </h2>
                <div className="overflow-x-auto rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)]">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-[var(--border-subtle)] bg-[var(--bg-elevated)] text-[10px] uppercase tracking-wider text-[var(--text-muted)]">
                      <tr>
                        <th className="px-3 py-2 font-medium">File</th>
                        <th className="px-3 py-2 font-medium">Language</th>
                        <th className="px-3 py-2 font-medium text-right">Lines</th>
                        <th className="px-3 py-2 font-medium text-right">Open</th>
                        <th className="px-3 py-2 font-medium text-right">Crit/High</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--border-subtle)] font-mono text-[11px]">
                      {fileWalkthrough.map(({ file, stats }) => (
                        <tr key={file.path} className="hover:bg-[var(--bg-elevated)]/60">
                          <td className="px-3 py-1.5 text-[var(--text-primary)] truncate max-w-[260px]">
                            {file.path}
                          </td>
                          <td className="px-3 py-1.5 text-[var(--text-muted)] font-sans">
                            {file.language}
                          </td>
                          <td className="px-3 py-1.5 text-right text-[var(--text-muted)]">
                            {file.lines}
                          </td>
                          <td className="px-3 py-1.5 text-right text-[var(--text-secondary)]">
                            {stats.open}
                          </td>
                          <td
                            className={`px-3 py-1.5 text-right ${
                              stats.crit > 0
                                ? "text-rose-600 dark:text-rose-400 font-semibold"
                                : "text-[var(--text-muted)]"
                            }`}
                          >
                            {stats.crit}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>
        )}

        {viewTab === "file" && activeFile && (
          <div className="h-[580px] lg:h-full">
            <CodeViewer
              file={activeFile}
              findings={allFindings}
              onSelectFinding={(id) => {
                onSelectFinding(id);
                onChangeTab("finding");
              }}
            />
          </div>
        )}

        {viewTab === "file" && !activeFile && (
          <div className="flex h-full flex-col items-center justify-center text-center py-12">
            <FileCode2 className="h-7 w-7 text-[var(--text-muted)] mb-2" />
            <p className="text-xs text-[var(--text-muted)]">
              Select a file from the left tree to inspect its source.
            </p>
          </div>
        )}

        {viewTab === "finding" && !finding && (
          <div className="flex h-full flex-col items-center justify-center text-center py-12">
            <CheckCircle2 className="h-8 w-8 text-emerald-500/80 mb-2" />
            <h2 className="text-sm font-medium text-[var(--text-primary)]">
              Select a finding
            </h2>
            <p className="mt-1 text-xs text-[var(--text-muted)] max-w-xs">
              Click any item or press <kbd className="rounded border border-[var(--border-subtle)] px-1">j</kbd>/<kbd className="rounded border border-[var(--border-subtle)] px-1">k</kbd> to review details and suggested patches.
            </p>
          </div>
        )}

        {viewTab === "finding" && finding && (
          <div className="space-y-4 max-w-5xl">
            {/* Header & actions */}
            <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[var(--border-subtle)] pb-3.5">
              <div className="space-y-1.5 min-w-0">
                <div className="flex flex-wrap items-center gap-1.5">
                  <SeverityBadge severity={finding.severity} />
                  <CategoryBadge category={finding.category} />
                  <SourceTag source={finding.source} />
                  <StatusPill status={finding.status} />
                  {finding.ruleId && (
                    <span className="rounded border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-1.5 py-0.5 font-mono text-[11px] text-[var(--text-secondary)]">
                      {finding.ruleId}
                    </span>
                  )}
                  {finding.cwe && (
                    <span className="rounded border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-1.5 py-0.5 font-mono text-[11px] text-[var(--text-muted)]">
                      {finding.cwe}
                    </span>
                  )}
                </div>

                <h2 className="text-base font-semibold text-[var(--text-primary)]">
                  {finding.title}
                </h2>
                <div className="flex flex-wrap items-center gap-3 text-xs">
                  <button
                    type="button"
                    onClick={() => onChangeTab("file")}
                    className="inline-flex items-center gap-1.5 font-mono text-emerald-600 dark:text-emerald-400 hover:underline cursor-pointer"
                  >
                    <FileCode2 className="h-3.5 w-3.5" />
                    {finding.file}:{finding.lineStart}–{finding.lineEnd}
                  </button>
                  {finding.owasp && (
                    <span className="text-[11px] text-[var(--text-muted)]">
                      {finding.owasp}
                    </span>
                  )}
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2 shrink-0">
                {finding.status === "open" &&
                  Boolean(finding.fixedCode) &&
                  finding.fixedCode.trim() !== finding.originalCode.trim() && (
                  <>
                    <button
                      type="button"
                      onClick={() => setEditingFix((v) => !v)}
                      className="inline-flex items-center gap-1.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1.5 text-xs text-[var(--text-secondary)] hover:border-[var(--border-strong)] hover:text-[var(--text-primary)] transition-colors cursor-pointer"
                    >
                      <Edit3 className="h-3.5 w-3.5" />
                      {editingFix ? "Preview Diff" : "Edit Patch"}
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        onApplyFix(finding, editingFix ? editedCode : undefined)
                      }
                      className="inline-flex items-center gap-1.5 rounded-md bg-emerald-500 px-3 py-1.5 text-xs font-medium text-slate-950 hover:bg-emerald-400 transition-colors cursor-pointer"
                    >
                      <CheckCircle2 className="h-3.5 w-3.5" />
                      Apply Fix
                    </button>
                  </>
                )}

                {finding.status === "fixed" && (
                  <button
                    type="button"
                    onClick={() => onRevertFix(finding)}
                    className="inline-flex items-center gap-1.5 rounded-md border border-amber-500/35 bg-amber-500/10 px-2.5 py-1.5 text-xs font-medium text-amber-700 dark:text-amber-300 hover:bg-amber-500/20 transition-colors cursor-pointer"
                  >
                    <Undo2 className="h-3.5 w-3.5" />
                    Undo Fix
                  </button>
                )}

                <button
                  type="button"
                  onClick={() => onToggleDismiss(finding)}
                  className="inline-flex items-center gap-1.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1.5 text-xs text-[var(--text-secondary)] hover:border-[var(--border-strong)] hover:text-[var(--text-primary)] transition-colors cursor-pointer"
                >
                  {finding.status === "dismissed" ? (
                    <>
                      <RotateCcw className="h-3.5 w-3.5" />
                      Reopen
                    </>
                  ) : (
                    <>
                      <EyeOff className="h-3.5 w-3.5" />
                      Dismiss
                    </>
                  )}
                </button>
              </div>
            </div>

            {/* Clean diff-first analysis strip (2x2 hairline grid) */}
            <dl className="grid grid-cols-1 md:grid-cols-2 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] overflow-hidden divide-y md:divide-y-0 divide-[var(--border-subtle)]">
              <div className="p-3 md:border-r md:border-b border-[var(--border-subtle)]">
                <dt className="text-[11px] font-semibold uppercase tracking-wider text-[var(--text-muted)] mb-1">
                  What&apos;s Wrong
                </dt>
                <dd className="text-xs leading-5 text-[var(--text-secondary)]">
                  {finding.description}
                </dd>
              </div>

              <div className="p-3 md:border-b border-[var(--border-subtle)] bg-[var(--diff-rem-bg)]">
                <dt className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-rose-700 dark:text-rose-300 mb-1">
                  <ShieldAlert className="h-3.5 w-3.5" />
                  Attacker Mindset (Defensive Risk)
                </dt>
                <dd className="text-xs leading-5 text-[var(--text-secondary)]">
                  {finding.attackerView}
                </dd>
              </div>

              <div className="p-3 md:border-r border-[var(--border-subtle)]">
                <dt className="text-[11px] font-semibold uppercase tracking-wider text-[var(--text-muted)] mb-1">
                  Impact
                </dt>
                <dd className="text-xs leading-5 text-[var(--text-secondary)]">
                  {finding.impact}
                </dd>
              </div>

              <div className="p-3 bg-[var(--diff-add-bg)]">
                <dt className="text-[11px] font-semibold uppercase tracking-wider text-emerald-700 dark:text-emerald-300 mb-1">
                  How to Fix
                </dt>
                <dd className="text-xs leading-5 text-[var(--text-secondary)]">
                  {finding.fixSummary}
                </dd>
              </div>
            </dl>

            {/* Editable patch or Diff viewer */}
            {editingFix ? (
              <div>
                <label
                  htmlFor="custom-patch-editor"
                  className="mb-1.5 block text-[11px] font-semibold uppercase tracking-wider text-[var(--text-muted)]"
                >
                  Edit Replacement Code Before Applying
                </label>
                <textarea
                  id="custom-patch-editor"
                  value={editedCode}
                  onChange={(e) => setEditedCode(e.target.value)}
                  rows={8}
                  className="w-full rounded-md border border-emerald-500/40 bg-[var(--bg-surface)] p-3 font-mono text-xs text-[var(--text-primary)] focus:outline-none"
                />
              </div>
            ) : finding.originalCode || finding.fixedCode ? (
              <div>
                <div className="mb-1.5 flex items-center justify-between gap-2">
                  <h3 className="text-[11px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                    Suggested Code Patch
                  </h3>
                  {finding.ruleId && (
                    <span className="font-mono text-[10px] text-[var(--text-muted)]">
                      Suppress: // codeguard-ignore {finding.ruleId}
                    </span>
                  )}
                </div>
                <DiffViewer
                  originalCode={finding.originalCode}
                  fixedCode={editedCode || finding.fixedCode}
                  lineStart={finding.lineStart}
                />
              </div>
            ) : null}

            {/* Follow-up AI Q&A & Unit Test Generator */}
            <div className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-3 space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                  <MessageSquare className="h-3.5 w-3.5 text-emerald-500" />
                  Follow-up AI Assistant
                </h3>
                <button
                  type="button"
                  disabled={asking || !hasAiKey}
                  onClick={() =>
                    sendAskRequest("test", "Write a regression unit test for this fix.")
                  }
                  className="inline-flex items-center gap-1.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-2.5 py-1 text-[11px] font-medium text-[var(--text-secondary)] hover:border-[var(--border-strong)] hover:text-[var(--text-primary)] disabled:text-[var(--text-muted)] disabled:cursor-not-allowed cursor-pointer"
                >
                  <FlaskConical className="h-3 w-3 text-emerald-500" />
                  Generate Unit Test
                </button>
              </div>

              <form onSubmit={handleAsk} className="flex gap-2">
                <input
                  type="text"
                  value={question}
                  onChange={(e) => setQuestion(e.target.value)}
                  placeholder='Ask about this finding (e.g. "Rewrite using Prisma")'
                  aria-label="Ask a follow-up question about this finding"
                  className="flex-1 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3 py-1.5 text-xs text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-emerald-500/50 focus:outline-none"
                />
                <button
                  type="submit"
                  disabled={asking || !question.trim() || !hasAiKey}
                  className="inline-flex items-center gap-1.5 rounded-md bg-emerald-500 px-3 py-1.5 text-xs font-medium text-slate-950 hover:bg-emerald-400 disabled:bg-[var(--bg-elevated)] disabled:text-[var(--text-muted)] disabled:border disabled:border-[var(--border-subtle)] cursor-pointer disabled:cursor-not-allowed"
                >
                  {asking ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Send className="h-3.5 w-3.5" />
                  )}
                  Ask
                </button>
              </form>

              {qaError && <p className="text-xs text-rose-600 dark:text-rose-400">{qaError}</p>}

              {qaAnswer && (
                <pre
                  className={`overflow-x-auto rounded-md border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3 text-xs leading-5 text-[var(--text-secondary)] whitespace-pre-wrap ${
                    qaMode === "test" ? "font-mono" : "font-sans"
                  }`}
                >
                  {qaAnswer}
                </pre>
              )}
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
