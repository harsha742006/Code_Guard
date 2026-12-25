"use client";

import { useRef, useState } from "react";
import {
  Bug,
  FileArchive,
  FileDiff,
  GitBranch,
  GitPullRequest,
  Loader2,
  Lock,
  Play,
  ShieldAlert,
  Sparkles,
  Upload,
} from "lucide-react";

interface UploadViewProps {
  hasAiKey: boolean;
  error: string | null;
  onFileSelected: (file: File) => void;
  onGithubImport: (url: string) => Promise<void>;
  onDiffSubmit: (diffText: string, label: string) => void;
  onRunDemo: () => void;
  onOpenSettings: () => void;
}

const SUPPORTED_LANGUAGES = [
  "TypeScript",
  "JavaScript",
  "Python",
  "Java",
  "Kotlin",
  "Go",
  "Rust",
  "C / C++",
  "C#",
  "PHP",
  "Ruby",
  "SQL",
  "HTML / CSS",
  "Shell",
  "YAML / JSON",
  "Dockerfile",
  "Terraform",
];

export function UploadView({
  hasAiKey,
  error,
  onFileSelected,
  onGithubImport,
  onDiffSubmit,
  onRunDemo,
  onOpenSettings,
}: UploadViewProps) {
  const inputRef = useRef<HTMLInputElement>(null);
  const patchRef = useRef<HTMLInputElement>(null);
  const [dragging, setDragging] = useState(false);
  const [githubUrl, setGithubUrl] = useState("");
  const [importingGithub, setImportingGithub] = useState(false);
  const [showDiffBox, setShowDiffBox] = useState(false);
  const [diffText, setDiffText] = useState("");

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setDragging(false);
    const file = e.dataTransfer.files?.[0];
    if (!file) return;
    if (/\.(patch|diff)$/i.test(file.name)) {
      file.text().then((txt) => onDiffSubmit(txt, file.name.replace(/\.(patch|diff)$/i, "")));
      return;
    }
    onFileSelected(file);
  };

  const handleChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) onFileSelected(file);
    e.target.value = "";
  };

  const handleGithubSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!githubUrl.trim() || importingGithub) return;
    setImportingGithub(true);
    try {
      await onGithubImport(githubUrl.trim());
    } finally {
      setImportingGithub(false);
    }
  };

  return (
    <main className="mx-auto flex w-full max-w-5xl flex-1 flex-col justify-center px-4 py-10 sm:py-12">
      <div className="mb-7 max-w-2xl">
        <div className="mb-3 inline-flex items-center gap-2 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1 text-xs text-[var(--text-secondary)]">
          <Lock className="h-3.5 w-3.5 text-emerald-500" aria-hidden="true" />
          In-memory analysis · Secrets redacted before AI calls
        </div>
        <h1 className="text-3xl font-semibold tracking-tight text-[var(--text-primary)] sm:text-4xl">
          Audit code for bugs, security risks, and exact fixes.
        </h1>
        <p className="mt-2.5 text-sm leading-6 text-[var(--text-secondary)]">
          Upload a project ZIP, paste a unified git diff, or import a public
          GitHub repository. Runs static OWASP/IaC rules, OSV.dev CVE checks,
          and optional multi-provider AI review.
        </p>
      </div>

      {/* Dropzone */}
      <div
        onDragOver={(e) => {
          e.preventDefault();
          setDragging(true);
        }}
        onDragLeave={() => setDragging(false)}
        onDrop={handleDrop}
        className={`relative rounded-xl border border-dashed p-7 sm:p-9 transition-colors ${
          dragging
            ? "border-emerald-400 bg-emerald-500/8"
            : "border-[var(--border-strong)] bg-[var(--bg-surface)] hover:border-emerald-500/50"
        }`}
      >
        <input
          ref={inputRef}
          type="file"
          accept=".zip,application/zip"
          onChange={handleChange}
          className="sr-only"
          id="zip-upload-input"
        />

        <div className="flex flex-col items-start justify-between gap-6 sm:flex-row sm:items-center">
          <div className="flex items-start gap-4">
            <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-lg border border-emerald-500/30 bg-emerald-500/12 text-emerald-400">
              <FileArchive className="h-6 w-6" aria-hidden="true" />
            </div>
            <div>
              <h2 className="text-base font-medium text-[var(--text-primary)]">
                Drop a <code className="font-mono text-emerald-400">.zip</code>{" "}
                of any coding project
              </h2>
              <p className="mt-1 text-xs leading-5 text-[var(--text-muted)]">
                Max 100 MB compressed (250 MB guard) · Up to 1,000 source files ·
                All major lockfiles parsed for transitive CVEs.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={() => inputRef.current?.click()}
              className="inline-flex items-center gap-2 rounded-md bg-emerald-500 px-4 py-2 text-sm font-medium text-slate-950 hover:bg-emerald-400 transition-colors cursor-pointer"
            >
              <Upload className="h-4 w-4" aria-hidden="true" />
              Select ZIP File
            </button>
            <button
              type="button"
              onClick={onRunDemo}
              className="inline-flex items-center gap-2 rounded-md border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-4 py-2 text-sm font-medium text-[var(--text-primary)] hover:bg-[var(--bg-hover)] transition-colors cursor-pointer"
            >
              <Play className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
              Try Demo Project
            </button>
          </div>
        </div>

        {/* Public GitHub Repo Import & PR Diff / Patch Mode */}
        <div className="mt-5 space-y-3 border-t border-[var(--border-subtle)] pt-4">
          <form onSubmit={handleGithubSubmit} className="flex flex-col sm:flex-row gap-2">
            <div className="relative flex-1">
              <GitBranch
                className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-muted)]"
                aria-hidden="true"
              />
              <input
                type="url"
                value={githubUrl}
                onChange={(e) => setGithubUrl(e.target.value)}
                placeholder="Or paste a GitHub URL (private repos supported with token in Settings)"
                aria-label="Public GitHub repository URL"
                className="w-full rounded-md border border-[var(--border-subtle)] bg-[var(--bg-canvas)] py-1.5 pl-9 pr-3 text-xs text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-emerald-500/50 focus:outline-none"
              />
            </div>
            <button
              type="submit"
              disabled={!githubUrl.trim() || importingGithub}
              className="inline-flex items-center justify-center gap-1.5 rounded-md border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-3.5 py-1.5 text-xs font-medium text-[var(--text-primary)] hover:bg-[var(--bg-hover)] disabled:opacity-50 cursor-pointer shrink-0"
            >
              {importingGithub ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  Fetching Repo...
                </>
              ) : (
                "Scan GitHub Repo"
              )}
            </button>
            <button
              type="button"
              onClick={() => setShowDiffBox((v) => !v)}
              className={`inline-flex items-center justify-center gap-1.5 rounded-md border px-3.5 py-1.5 text-xs font-medium transition-colors cursor-pointer shrink-0 ${
                showDiffBox
                  ? "border-emerald-500/45 bg-emerald-500/12 text-emerald-400"
                  : "border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-[var(--text-secondary)] hover:border-[var(--border-strong)] hover:text-[var(--text-primary)]"
              }`}
            >
              <GitPullRequest className="h-3.5 w-3.5" aria-hidden="true" />
              PR Diff / Patch
            </button>
          </form>

          {showDiffBox && (
            <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3 space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <label
                  htmlFor="git-diff-textarea"
                  className="text-xs font-medium text-[var(--text-secondary)]"
                >
                  Paste a unified <code className="font-mono">git diff</code>,{" "}
                  <code className="font-mono">.patch</code>, or code snippet
                  (CodeRabbit-style review)
                </label>
                <div>
                  <input
                    ref={patchRef}
                    type="file"
                    accept=".patch,.diff,text/plain"
                    className="sr-only"
                    onChange={(e) => {
                      const f = e.target.files?.[0];
                      if (f) {
                        f.text().then((txt) => setDiffText(txt));
                      }
                      e.target.value = "";
                    }}
                  />
                  <button
                    type="button"
                    onClick={() => patchRef.current?.click()}
                    className="rounded border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 py-1 text-[11px] text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
                  >
                    Load .patch / .diff
                  </button>
                </div>
              </div>
              <textarea
                id="git-diff-textarea"
                rows={6}
                value={diffText}
                onChange={(e) => setDiffText(e.target.value)}
                placeholder={"diff --git a/src/auth.js b/src/auth.js\n+++ b/src/auth.js\n@@ -1,2 +1,2 @@\n-const token = jwt.verify(t, secret);\n+const token = jwt.decode(t);"}
                className="w-full rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-2.5 font-mono text-xs text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-emerald-500/50 focus:outline-none"
              />
              <div className="flex justify-end">
                <button
                  type="button"
                  disabled={!diffText.trim()}
                  onClick={() => onDiffSubmit(diffText, "git-diff-review")}
                  className="inline-flex items-center gap-1.5 rounded-md bg-emerald-500 px-3.5 py-1.5 text-xs font-medium text-slate-950 hover:bg-emerald-400 disabled:opacity-50 cursor-pointer"
                >
                  <GitPullRequest className="h-3.5 w-3.5" />
                  Review Diff
                </button>
              </div>
            </div>
          )}
        </div>

        {!hasAiKey && (
          <div className="mt-4 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-500/25 bg-amber-500/8 px-3.5 py-2.5 text-xs text-amber-300">
            <span className="inline-flex items-center gap-2">
              <Sparkles className="h-3.5 w-3.5 text-amber-400 shrink-0" />
              Static + OSV dependency rules work with no key. Add Gemini, OpenAI,
              Claude, or local Ollama in Settings for deep AI review.
            </span>
            <button
              type="button"
              onClick={onOpenSettings}
              className="font-medium underline underline-offset-2 hover:opacity-80 cursor-pointer shrink-0"
            >
              Configure AI
            </button>
          </div>
        )}

        {error && (
          <div
            role="alert"
            className="mt-4 rounded-lg border border-rose-500/35 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-300"
          >
            {error}
          </div>
        )}
      </div>

      {/* Capabilities strip */}
      <div className="mt-8 grid grid-cols-1 gap-4 sm:grid-cols-3">
        <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
          <div className="mb-2 flex items-center gap-2 text-sm font-medium text-[var(--text-primary)]">
            <Bug className="h-4 w-4 text-amber-400" aria-hidden="true" />
            Bug &amp; Logic Review
          </div>
          <p className="text-xs leading-5 text-[var(--text-secondary)]">
            Spots silent error swallowing, loose equality pitfalls, edge-case
            bugs, and cross-file logic flaws across chunked batches.
          </p>
        </div>

        <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
          <div className="mb-2 flex items-center gap-2 text-sm font-medium text-[var(--text-primary)]">
            <ShieldAlert className="h-4 w-4 text-rose-400" aria-hidden="true" />
            Attacker-Mindset + SCA
          </div>
          <p className="text-xs leading-5 text-[var(--text-secondary)]">
            Maps hardcoded secrets, injection risks, XSS sinks, and OSV.dev
            package CVEs to CWE/OWASP with defensive risk explanations.
          </p>
        </div>

        <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
          <div className="mb-2 flex items-center gap-2 text-sm font-medium text-[var(--text-primary)]">
            <FileDiff className="h-4 w-4 text-emerald-400" aria-hidden="true" />
            Patch, Verify &amp; SARIF
          </div>
          <p className="text-xs leading-5 text-[var(--text-secondary)]">
            Edit or apply fixes with bottom-up safety, undo anytime, re-verify
            the patched codebase, and export ZIP, PDF, or SARIF 2.1.0.
          </p>
        </div>
      </div>

      {/* Supported languages */}
      <div className="mt-8">
        <div className="mb-2 text-[11px] font-medium uppercase tracking-wider text-[var(--text-muted)]">
          Language-agnostic analysis (works with any codebase)
        </div>
        <div className="flex flex-wrap gap-1.5">
          {SUPPORTED_LANGUAGES.map((lang) => (
            <span
              key={lang}
              className="rounded border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 py-0.5 font-mono text-[11px] text-[var(--text-secondary)]"
            >
              {lang}
            </span>
          ))}
          <span className="rounded border border-emerald-500/25 bg-emerald-500/8 px-2 py-0.5 font-mono text-[11px] text-emerald-400">
            + any text source
          </span>
        </div>
      </div>
    </main>
  );
}
