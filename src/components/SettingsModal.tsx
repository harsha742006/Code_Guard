"use client";

import { useEffect, useState } from "react";
import {
  CheckCircle2,
  ExternalLink,
  Eye,
  EyeOff,
  KeyRound,
  X,
} from "lucide-react";
import type { AiProvider, CustomRule, Severity, UserSettings } from "@/types/audit";

interface SettingsModalProps {
  isOpen: boolean;
  settings: UserSettings;
  hasServerGeminiKey: boolean;
  localScanners: { semgrep: boolean; bandit: boolean };
  onSave: (next: UserSettings) => void;
  onClose: () => void;
}

const PROVIDER_MODELS: Record<AiProvider, string[]> = {
  gemini: ["gemini-3.5-flash-lite", "gemini-3.8-flash", "gemini-3.1-pro-preview"],
  ollama: ["qwen2.5-coder:7b", "llama3.1:8b", "deepseek-coder-v2"],
  openai: ["gpt-4o-mini", "gpt-4o", "o3-mini"],
  anthropic: ["claude-3-5-sonnet-latest", "claude-3-5-haiku-latest"],
};

export function SettingsModal({
  isOpen,
  settings,
  hasServerGeminiKey,
  localScanners,
  onSave,
  onClose,
}: SettingsModalProps) {
  const [provider, setProvider] = useState<AiProvider>(settings.provider);
  const [apiKey, setApiKey] = useState(settings.apiKey);
  const [model, setModel] = useState(settings.model);
  const [ollamaUrl, setOllamaUrl] = useState(settings.ollamaUrl);
  const [githubToken, setGithubToken] = useState(settings.githubToken ?? "");
  const [useAi, setUseAi] = useState(settings.useAiWhenAvailable);
  const [enableSca, setEnableSca] = useState(settings.enableSca);
  const [enableLocalScanners, setEnableLocalScanners] = useState(
    settings.enableLocalScanners !== false
  );
  const [codingGuidelines, setCodingGuidelines] = useState(
    settings.codingGuidelines ?? ""
  );
  const [customRules, setCustomRules] = useState<CustomRule[]>(
    settings.customRules ?? []
  );
  const [newRuleTitle, setNewRuleTitle] = useState("");
  const [newRulePattern, setNewRulePattern] = useState("");
  const [newRuleSeverity, setNewRuleSeverity] = useState<Severity>("medium");
  const [showKey, setShowKey] = useState(false);

  useEffect(() => {
    if (!isOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [isOpen, onClose]);

  if (!isOpen) return null;

  const handleProviderChange = (nextProvider: AiProvider) => {
    setProvider(nextProvider);
    setModel(PROVIDER_MODELS[nextProvider][0]);
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    onSave({
      ...settings,
      provider,
      apiKey: apiKey.trim(),
      model: model.trim() || PROVIDER_MODELS[provider][0],
      ollamaUrl: ollamaUrl.trim() || "http://localhost:11434",
      githubToken: githubToken.trim(),
      useAiWhenAvailable: useAi,
      enableSca,
      enableLocalScanners,
      codingGuidelines,
      customRules,
    });
    onClose();
  };

  const addCustomRule = () => {
    if (!newRuleTitle.trim() || !newRulePattern.trim()) return;
    setCustomRules((prev) => [
      ...prev,
      {
        id: `CUSTOM-${prev.length + 1}`,
        title: newRuleTitle.trim(),
        pattern: newRulePattern.trim(),
        severity: newRuleSeverity,
        fixSummary: "Update code to comply with this project rule.",
      },
    ]);
    setNewRuleTitle("");
    setNewRulePattern("");
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-xs"
      role="dialog"
      aria-modal="true"
      aria-labelledby="settings-title"
    >
      <div className="w-full max-w-lg rounded-xl border border-[var(--border-strong)] bg-[var(--bg-surface)] shadow-2xl overflow-hidden max-h-[90vh] overflow-y-auto">
        <div className="flex items-center justify-between border-b border-[var(--border-subtle)] px-5 py-3.5">
          <div className="flex items-center gap-2">
            <KeyRound className="h-4 w-4 text-emerald-400" />
            <h2
              id="settings-title"
              className="text-sm font-semibold text-[var(--text-primary)]"
            >
              AI Engine, Scanners &amp; Privacy Settings
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close settings"
            className="rounded p-1 text-[var(--text-muted)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)] cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-5 space-y-4">
          {hasServerGeminiKey && provider === "gemini" && (
            <div className="flex items-center gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-400">
              <CheckCircle2 className="h-4 w-4 shrink-0" />
              Server <code className="font-mono">.env.local</code> has a{" "}
              <code className="font-mono">GEMINI_API_KEY</code> configured.
            </div>
          )}

          <div>
            <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1.5">
              AI Provider
            </label>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-1.5">
              {(
                [
                  ["gemini", "Gemini"],
                  ["ollama", "Ollama (Local)"],
                  ["openai", "OpenAI"],
                  ["anthropic", "Claude"],
                ] as const
              ).map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  onClick={() => handleProviderChange(id)}
                  className={`rounded-md border px-2.5 py-1.5 text-xs font-medium transition-colors cursor-pointer ${
                    provider === id
                      ? "border-emerald-500/50 bg-emerald-500/15 text-emerald-400"
                      : "border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-[var(--text-secondary)] hover:border-[var(--border-strong)]"
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          {provider === "ollama" ? (
            <div>
              <label
                htmlFor="ollama-url-input"
                className="block text-xs font-medium text-[var(--text-secondary)] mb-1.5"
              >
                Ollama Base URL (100% local, no API key needed)
              </label>
              <input
                id="ollama-url-input"
                type="url"
                value={ollamaUrl}
                onChange={(e) => setOllamaUrl(e.target.value)}
                placeholder="http://localhost:11434"
                className="w-full rounded-md border border-[var(--border-strong)] bg-[var(--bg-canvas)] px-3 py-2 font-mono text-xs text-[var(--text-primary)] focus:border-emerald-500 focus:outline-none"
              />
            </div>
          ) : (
            <div>
              <label
                htmlFor="ai-key-input"
                className="block text-xs font-medium text-[var(--text-secondary)] mb-1.5"
              >
                {provider === "gemini"
                  ? "Google Gemini API Key"
                  : provider === "openai"
                    ? "OpenAI API Key"
                    : "Anthropic API Key"}{" "}
                (stored in your browser only)
              </label>
              <div className="relative">
                <input
                  id="ai-key-input"
                  type={showKey ? "text" : "password"}
                  value={apiKey}
                  onChange={(e) => setApiKey(e.target.value)}
                  placeholder={
                    provider === "gemini"
                      ? "AIza..."
                      : provider === "openai"
                        ? "sk-..."
                        : "sk-ant-..."
                  }
                  className="w-full rounded-md border border-[var(--border-strong)] bg-[var(--bg-canvas)] py-2 pl-3 pr-10 font-mono text-xs text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-emerald-500 focus:outline-none"
                />
                <button
                  type="button"
                  onClick={() => setShowKey((v) => !v)}
                  aria-label={showKey ? "Hide API key" : "Show API key"}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
                >
                  {showKey ? (
                    <EyeOff className="h-4 w-4" />
                  ) : (
                    <Eye className="h-4 w-4" />
                  )}
                </button>
              </div>
              <p className="mt-1.5 text-[11px] text-[var(--text-muted)]">
                Secrets in your source files are automatically redacted to{" "}
                <code className="font-mono">[REDACTED_SECRET]</code> before leaving
                your machine.
              </p>
            </div>
          )}

          <div>
            <label
              htmlFor="ai-model-input"
              className="block text-xs font-medium text-[var(--text-secondary)] mb-1.5"
            >
              Model Name
            </label>
            <input
              id="ai-model-input"
              list="model-suggestions"
              value={model}
              onChange={(e) => setModel(e.target.value)}
              className="w-full rounded-md border border-[var(--border-strong)] bg-[var(--bg-canvas)] px-3 py-2 font-mono text-xs text-[var(--text-primary)] focus:border-emerald-500 focus:outline-none"
            />
            <datalist id="model-suggestions">
              {PROVIDER_MODELS[provider].map((m) => (
                <option key={m} value={m} />
              ))}
            </datalist>
          </div>

          <div className="space-y-2">
            <label className="flex items-center gap-2.5 text-xs text-[var(--text-secondary)] cursor-pointer">
              <input
                type="checkbox"
                checked={useAi}
                onChange={(e) => setUseAi(e.target.checked)}
                className="h-4 w-4 rounded border-[var(--border-strong)] accent-emerald-500"
              />
              Run chunked AI deep review when provider is configured
            </label>

            <label className="flex items-center gap-2.5 text-xs text-[var(--text-secondary)] cursor-pointer">
              <input
                type="checkbox"
                checked={enableSca}
                onChange={(e) => setEnableSca(e.target.checked)}
                className="h-4 w-4 rounded border-[var(--border-strong)] accent-emerald-500"
              />
              Check direct &amp; transitive deps against OSV.dev (npm, yarn, pnpm, PyPI, Go, Cargo, Maven, Ruby, PHP, NuGet)
            </label>

            <label className="flex items-center gap-2.5 text-xs text-[var(--text-secondary)] cursor-pointer">
              <input
                type="checkbox"
                checked={enableLocalScanners}
                onChange={(e) => setEnableLocalScanners(e.target.checked)}
                className="h-4 w-4 rounded border-[var(--border-strong)] accent-emerald-500"
              />
              <span>
                Run installed local AST scanners (Semgrep:{" "}
                <strong>{localScanners.semgrep ? "detected" : "not found"}</strong> · Bandit:{" "}
                <strong>{localScanners.bandit ? "detected" : "not found"}</strong>)
              </span>
            </label>
          </div>

          <div className="space-y-3 border-t border-[var(--border-subtle)] pt-3">
            <div>
              <label
                htmlFor="github-token-input"
                className="block text-xs font-medium text-[var(--text-secondary)] mb-1"
              >
                Optional GitHub Token (for private repo imports, browser only)
              </label>
              <input
                id="github-token-input"
                type="password"
                value={githubToken}
                onChange={(e) => setGithubToken(e.target.value)}
                placeholder="ghp_... or github_pat_..."
                className="w-full rounded-md border border-[var(--border-strong)] bg-[var(--bg-canvas)] px-3 py-1.5 font-mono text-xs text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-emerald-500 focus:outline-none"
              />
            </div>

            <div>
              <label
                htmlFor="coding-guidelines-input"
                className="block text-xs font-medium text-[var(--text-secondary)] mb-1"
              >
                Team Coding Guidelines (CodeRabbit-style instructions)
              </label>
              <textarea
                id="coding-guidelines-input"
                rows={2}
                value={codingGuidelines}
                onChange={(e) => setCodingGuidelines(e.target.value)}
                placeholder="e.g. Enforce Zod validation on all POST handlers; prefer parameterized Drizzle queries."
                className="w-full rounded-md border border-[var(--border-strong)] bg-[var(--bg-canvas)] px-3 py-1.5 text-xs text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-emerald-500 focus:outline-none"
              />
            </div>

            <div className="space-y-2">
              <div className="text-xs font-medium text-[var(--text-secondary)]">
                Custom Regex Rules ({customRules.length})
              </div>
              <div className="flex flex-wrap gap-1.5">
                <input
                  type="text"
                  value={newRuleTitle}
                  onChange={(e) => setNewRuleTitle(e.target.value)}
                  placeholder="Rule title"
                  className="flex-1 min-w-[120px] rounded-md border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-2.5 py-1 text-xs text-[var(--text-primary)]"
                />
                <input
                  type="text"
                  value={newRulePattern}
                  onChange={(e) => setNewRulePattern(e.target.value)}
                  placeholder="Regex (e.g. console\\.log\\()"
                  className="flex-1 min-w-[130px] rounded-md border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-2.5 py-1 font-mono text-xs text-[var(--text-primary)]"
                />
                <select
                  value={newRuleSeverity}
                  onChange={(e) => setNewRuleSeverity(e.target.value as Severity)}
                  aria-label="Custom rule severity"
                  className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-2 py-1 text-xs text-[var(--text-primary)]"
                >
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                </select>
                <button
                  type="button"
                  onClick={addCustomRule}
                  className="rounded-md border border-emerald-500/40 bg-emerald-500/12 px-2.5 py-1 text-xs font-medium text-emerald-600 dark:text-emerald-400 hover:bg-emerald-500/20 cursor-pointer"
                >
                  Add
                </button>
              </div>
              {customRules.length > 0 && (
                <ul className="space-y-1">
                  {customRules.map((cr) => (
                    <li
                      key={cr.id}
                      className="flex items-center justify-between gap-2 rounded bg-[var(--bg-canvas)] border border-[var(--border-subtle)] px-2.5 py-1 text-[11px]"
                    >
                      <span className="truncate text-[var(--text-secondary)]">
                        <strong className="font-mono">{cr.id}</strong>: {cr.title}{" "}
                        <code className="text-[var(--text-muted)]">/{cr.pattern}/</code>
                      </span>
                      <button
                        type="button"
                        onClick={() =>
                          setCustomRules((prev) =>
                            prev.filter((r) => r.id !== cr.id)
                          )
                        }
                        className="text-rose-600 dark:text-rose-400 hover:underline cursor-pointer shrink-0"
                      >
                        Remove
                      </button>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>

          {provider === "gemini" && (
            <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3.5 text-xs space-y-1.5">
              <div className="font-medium text-[var(--text-primary)]">
                How to get a free Gemini API key:
              </div>
              <ol className="list-decimal list-inside space-y-1 text-[var(--text-secondary)]">
                <li>
                  Open{" "}
                  <a
                    href="https://aistudio.google.com/"
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-1 text-emerald-400 hover:underline"
                  >
                    Google AI Studio
                    <ExternalLink className="h-3 w-3" />
                  </a>
                </li>
                <li>Sign in and click Get API key → Create API key.</li>
                <li>
                  Paste it above (or set <code className="font-mono">GEMINI_API_KEY</code> in{" "}
                  <code className="font-mono">.env.local</code>).
                </li>
              </ol>
            </div>
          )}

          <div className="flex items-center justify-end gap-2 pt-2 border-t border-[var(--border-subtle)]">
            <button
              type="button"
              onClick={onClose}
              className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-3 py-1.5 text-xs text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="rounded-md bg-emerald-500 px-3.5 py-1.5 text-xs font-medium text-slate-950 hover:bg-emerald-400 cursor-pointer"
            >
              Save Settings
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
