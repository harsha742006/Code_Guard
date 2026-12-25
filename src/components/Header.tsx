"use client";

import {
  History,
  Moon,
  RotateCcw,
  Settings,
  ShieldCheck,
  Sparkles,
  Sun,
} from "lucide-react";
import { ExportMenu } from "./ExportMenu";
import type { AiProvider, AuditReport, ProjectFile } from "@/types/audit";

interface HeaderProps {
  hasAiKey: boolean;
  provider: AiProvider;
  theme: "dark" | "light";
  report: AuditReport | null;
  files: ProjectFile[];
  historyCount: number;
  onToggleTheme: () => void;
  onOpenSettings: () => void;
  onOpenHistory: () => void;
  onNewScan: () => void;
  onRescanWithAi?: () => void;
}

const PROVIDER_LABEL: Record<AiProvider, string> = {
  gemini: "Gemini",
  ollama: "Ollama Local",
  openai: "OpenAI",
  anthropic: "Claude",
};

export function Header({
  hasAiKey,
  provider,
  theme,
  report,
  files,
  historyCount,
  onToggleTheme,
  onOpenSettings,
  onOpenHistory,
  onNewScan,
  onRescanWithAi,
}: HeaderProps) {
  return (
    <header className="sticky top-0 z-30 border-b border-[var(--border-subtle)] bg-[var(--bg-canvas)]/95 backdrop-blur">
      <div className="mx-auto flex h-14 max-w-[1600px] items-center justify-between gap-3 px-4">
        <div className="flex items-center gap-3 min-w-0">
          <button
            type="button"
            onClick={onNewScan}
            className="flex items-center gap-2.5 text-left group cursor-pointer"
          >
            <div className="flex h-8 w-8 items-center justify-center rounded-md border border-emerald-500/35 bg-emerald-500/12 text-emerald-400">
              <ShieldCheck className="h-4.5 w-4.5" aria-hidden="true" />
            </div>
            <div className="leading-tight">
              <div className="flex items-center gap-1.5 font-semibold tracking-tight text-sm text-[var(--text-primary)]">
                CodeGuard
                <span className="font-mono text-[10px] font-medium text-emerald-400 border border-emerald-500/30 bg-emerald-500/10 px-1 py-0.2 rounded">
                  AI
                </span>
              </div>
              <div className="hidden sm:block text-[11px] text-[var(--text-muted)]">
                Code Review &amp; Defensive Security Studio
              </div>
            </div>
          </button>

          <button
            type="button"
            onClick={onOpenSettings}
            className={`hidden lg:inline-flex whitespace-nowrap shrink-0 items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium transition-colors cursor-pointer ${
              hasAiKey
                ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 hover:bg-emerald-500/15"
                : "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-400 hover:bg-amber-500/15"
            }`}
            title="Configure AI provider & API key"
          >
            <Sparkles className="h-3 w-3" aria-hidden="true" />
            {hasAiKey
              ? `${PROVIDER_LABEL[provider]} Ready`
              : "Static Only · Configure AI"}
          </button>
        </div>

        <nav className="flex items-center gap-2" aria-label="Workspace actions">
          {report && report.mode === "static-only" && hasAiKey && onRescanWithAi && (
            <button
              type="button"
              onClick={onRescanWithAi}
              className="hidden sm:inline-flex items-center gap-1.5 rounded-md border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-1.5 text-xs font-medium text-emerald-400 hover:bg-emerald-500/25 transition-colors cursor-pointer"
            >
              <Sparkles className="h-3.5 w-3.5" aria-hidden="true" />
              Run AI Deep Audit
            </button>
          )}

          {report && <ExportMenu report={report} files={files} />}

          <button
            type="button"
            onClick={onOpenHistory}
            className="inline-flex items-center gap-1.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1.5 text-xs text-[var(--text-secondary)] hover:border-[var(--border-strong)] hover:text-[var(--text-primary)] transition-colors cursor-pointer"
            aria-label="Open scan history"
          >
            <History className="h-3.5 w-3.5" aria-hidden="true" />
            <span className="hidden sm:inline">History</span>
            {historyCount > 0 && (
              <span className="rounded bg-[var(--bg-elevated)] px-1 font-mono text-[10px] text-[var(--text-muted)]">
                {historyCount}
              </span>
            )}
          </button>

          <button
            type="button"
            onClick={onToggleTheme}
            className="inline-flex items-center justify-center rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-1.5 text-xs text-[var(--text-secondary)] hover:border-[var(--border-strong)] hover:text-[var(--text-primary)] transition-colors cursor-pointer"
            aria-label={
              theme === "dark" ? "Switch to light theme" : "Switch to dark theme"
            }
            title={theme === "dark" ? "Light mode" : "Dark mode"}
          >
            {theme === "dark" ? (
              <Sun className="h-3.5 w-3.5" />
            ) : (
              <Moon className="h-3.5 w-3.5" />
            )}
          </button>

          <button
            type="button"
            onClick={onOpenSettings}
            className="inline-flex items-center gap-1.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1.5 text-xs text-[var(--text-secondary)] hover:border-[var(--border-strong)] hover:text-[var(--text-primary)] transition-colors cursor-pointer"
            aria-label="Open API settings"
          >
            <Settings className="h-3.5 w-3.5" aria-hidden="true" />
            <span className="hidden sm:inline">Settings</span>
          </button>

          {report && (
            <button
              type="button"
              onClick={onNewScan}
              className="inline-flex whitespace-nowrap shrink-0 items-center gap-1.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-2.5 py-1.5 text-xs font-medium text-[var(--text-primary)] hover:border-[var(--border-strong)] transition-colors cursor-pointer"
            >
              <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
              <span className="hidden sm:inline">New Scan</span>
            </button>
          )}
        </nav>
      </div>
    </header>
  );
}
