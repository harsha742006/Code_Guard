"use client";

import { CheckCircle2, Circle, Loader2, ShieldCheck, XCircle } from "lucide-react";

interface ScanningViewProps {
  projectName: string;
  currentStep: number;
  statusMessage: string;
  fileCount: number;
  liveStaticCount: number;
  useAi: boolean;
  onCancel: () => void;
}

const STEPS = [
  { label: "Extracting archive safely (zip-slip & size guards)" },
  { label: "Filtering source files & detecting languages" },
  { label: "Running static rules & OSV.dev dependency CVE scan" },
  { label: "Running chunked AI deep review (secrets auto-redacted)" },
  { label: "Scoring risk posture & building diff studio" },
];

export function ScanningView({
  projectName,
  currentStep,
  statusMessage,
  fileCount,
  liveStaticCount,
  useAi,
  onCancel,
}: ScanningViewProps) {
  return (
    <main className="mx-auto flex w-full max-w-xl flex-1 flex-col justify-center px-4 py-12">
      <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-6 sm:p-8">
        <div className="flex items-start justify-between gap-3 mb-6">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-emerald-500/30 bg-emerald-500/12 text-emerald-400">
              <ShieldCheck className="h-5 w-5" aria-hidden="true" />
            </div>
            <div>
              <h1 className="text-base font-semibold text-[var(--text-primary)]">
                Auditing <span className="font-mono text-emerald-400">{projectName}</span>
              </h1>
              <p className="text-xs text-[var(--text-muted)]">
                {fileCount > 0 ? `${fileCount} source files queued` : "Preparing workspace"}
                {liveStaticCount > 0 ? ` · ${liveStaticCount} static hits found` : ""}
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={onCancel}
            className="inline-flex items-center gap-1 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-2.5 py-1 text-xs text-[var(--text-secondary)] hover:border-rose-500/40 hover:text-rose-400 cursor-pointer"
          >
            <XCircle className="h-3.5 w-3.5" />
            Cancel
          </button>
        </div>

        <ol className="space-y-3" aria-live="polite">
          {STEPS.map((step, idx) => {
            const done = idx < currentStep;
            const active = idx === currentStep;
            const skippedAi = idx === 3 && !useAi;

            return (
              <li
                key={step.label}
                className={`flex items-center gap-3 rounded-lg border px-3 py-2.5 text-xs transition-colors ${
                  active
                    ? "border-emerald-500/35 bg-emerald-500/8 text-[var(--text-primary)]"
                    : done
                      ? "border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-[var(--text-secondary)]"
                      : "border-transparent text-[var(--text-muted)]"
                }`}
              >
                {done ? (
                  <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
                ) : active ? (
                  <Loader2 className="h-4 w-4 shrink-0 animate-spin text-emerald-400" />
                ) : (
                  <Circle className="h-4 w-4 shrink-0 text-[var(--border-strong)]" />
                )}
                <span className={skippedAi ? "line-through opacity-60" : ""}>
                  {skippedAi
                    ? "AI deep review (skipped — configure provider in Settings)"
                    : active && statusMessage
                      ? statusMessage
                      : step.label}
                </span>
              </li>
            );
          })}
        </ol>
      </div>
    </main>
  );
}
