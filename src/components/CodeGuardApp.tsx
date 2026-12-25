"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type {
  AuditReport,
  Finding,
  FindingCategory,
  ProjectFile,
  SavedReportMeta,
  Severity,
  StreamEvent,
  UserSettings,
} from "@/types/audit";
import { extractProjectZip, type ExtractedZipResult } from "@/lib/zip-handler";
import { createDemoProjectFile } from "@/lib/demo-project";
import { parseUnifiedDiffToFiles } from "@/lib/diff-import";
import {
  applyFindingPatch,
  applyMultiplePatches,
  revertFindingPatch,
} from "@/lib/diff-utils";
import { calculateScores, countBySeverity } from "@/lib/scoring";
import {
  clearAllHistory,
  deleteHistoryEntry,
  loadHistoryEntries,
  saveHistoryEntry,
} from "@/lib/history-db";
import { Header } from "./Header";
import { UploadView } from "./UploadView";
import { ScanningView } from "./ScanningView";
import { SummaryStrip } from "./SummaryStrip";
import { FileTree } from "./FileTree";
import { FindingList } from "./FindingList";
import { FindingInspector } from "./FindingInspector";
import { SettingsModal } from "./SettingsModal";
import { HistoryModal } from "./HistoryModal";

const SETTINGS_STORAGE_KEY = "codeguard_settings_v2";

const DEFAULT_SETTINGS: UserSettings = {
  provider: "gemini",
  apiKey: "",
  model: "gemini-3.5-flash-lite",
  ollamaUrl: "http://localhost:11434",
  githubToken: "",
  useAiWhenAvailable: true,
  enableSca: true,
  enableLocalScanners: true,
  theme: "dark",
  codingGuidelines: "",
  customRules: [],
};

export function CodeGuardApp() {
  const [phase, setPhase] = useState<"upload" | "scanning" | "results">("upload");
  const [scanStep, setScanStep] = useState(0);
  const [scanMessage, setScanMessage] = useState("");
  const [liveStaticCount, setLiveStaticCount] = useState(0);
  const [scanProjectName, setScanProjectName] = useState("");
  const [scanFileCount, setScanFileCount] = useState(0);
  const [error, setError] = useState<string | null>(null);

  const [settings, setSettings] = useState<UserSettings>(DEFAULT_SETTINGS);
  const [hasServerGeminiKey, setHasServerGeminiKey] = useState(false);
  const [localScanners, setLocalScanners] = useState({
    semgrep: false,
    bandit: false,
  });
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [historyOpen, setHistoryOpen] = useState(false);
  const [history, setHistory] = useState<SavedReportMeta[]>([]);

  const [files, setFiles] = useState<ProjectFile[]>([]);
  const [report, setReport] = useState<AuditReport | null>(null);

  const [selectedFile, setSelectedFile] = useState<string | null>(null);
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);
  const [selectedSeverity, setSelectedSeverity] = useState<Severity | "all">("all");
  const [selectedCategory, setSelectedCategory] = useState<FindingCategory | "all">("all");
  const [searchQuery, setSearchQuery] = useState("");
  const [viewTab, setViewTab] = useState<"finding" | "file" | "architecture">("finding");
  const [patchMessage, setPatchMessage] = useState<string | null>(null);

  const abortRef = useRef<AbortController | null>(null);

  // Apply theme class to <html>
  useEffect(() => {
    const root = document.documentElement;
    if (settings.theme === "light") {
      root.classList.add("light");
      root.classList.remove("dark");
    } else {
      root.classList.add("dark");
      root.classList.remove("light");
    }
  }, [settings.theme]);

  // Load persisted settings, IndexedDB history, and check server key
  useEffect(() => {
    let active = true;

    Promise.resolve().then(() => {
      if (!active) return;
      try {
        const savedSettings = localStorage.getItem(SETTINGS_STORAGE_KEY);
        if (savedSettings) {
          const parsed = JSON.parse(savedSettings) as Partial<UserSettings>;
          const migratedModel =
            parsed.model === "gemini-2.5-flash"
              ? "gemini-3.5-flash-lite"
              : parsed.model === "gemini-2.5-pro"
                ? "gemini-3.1-pro-preview"
                : parsed.model;
          setSettings({
            ...DEFAULT_SETTINGS,
            ...parsed,
            model: migratedModel ?? DEFAULT_SETTINGS.model,
          });
        }
      } catch {
        // Ignore storage errors
      }
    });

    loadHistoryEntries().then((items) => {
      if (active) setHistory(items);
    });

    fetch("/api/health")
      .then((r) => r.json())
      .then(
        (data: {
          hasServerGeminiKey?: boolean;
          localScanners?: { semgrep: boolean; bandit: boolean };
        }) => {
          if (!active) return;
          setHasServerGeminiKey(Boolean(data.hasServerGeminiKey));
          if (data.localScanners) setLocalScanners(data.localScanners);
        }
      )
      .catch(() => {});

    return () => {
      active = false;
    };
  }, []);

  const hasAiKey = Boolean(
    settings.provider === "ollama" ||
      settings.apiKey.trim().length > 8 ||
      (settings.provider === "gemini" && hasServerGeminiKey)
  );

  const showPatchNotice = useCallback((msg: string) => {
    setPatchMessage(msg);
    setTimeout(() => setPatchMessage(null), 3200);
  }, []);

  const saveSettings = useCallback((next: UserSettings) => {
    setSettings(next);
    try {
      localStorage.setItem(SETTINGS_STORAGE_KEY, JSON.stringify(next));
    } catch {
      // Ignore storage errors
    }
  }, []);

  const pushHistory = useCallback((nextReport: AuditReport, nextFiles: ProjectFile[]) => {
    const entry: SavedReportMeta = {
      id: nextReport.id,
      projectName: nextReport.projectName,
      timestamp: nextReport.timestamp,
      mode: nextReport.mode,
      modelUsed: nextReport.modelUsed,
      scores: nextReport.scores,
      counts: nextReport.counts,
      filesScanned: nextReport.filesScanned,
      totalFindings: nextReport.findings.length,
      report: nextReport,
      files: nextFiles,
    };
    saveHistoryEntry(entry);
    setHistory((prev) => [entry, ...prev.filter((i) => i.id !== entry.id)].slice(0, 20));
  }, []);

  const runAnalysis = useCallback(
    async (
      projectName: string,
      extractedFiles: ProjectFile[],
      skippedFiles: number,
      overrideEnableAi?: boolean,
      warnings?: string[]
    ) => {
      abortRef.current?.abort();
      const controller = new AbortController();
      abortRef.current = controller;

      setScanProjectName(projectName);
      setScanFileCount(extractedFiles.length);
      setLiveStaticCount(0);
      setScanMessage("Starting analysis...");
      setPhase("scanning");
      setScanStep(2);
      setError(null);

      try {
        const headers: Record<string, string> = {
          "Content-Type": "application/json",
          Accept: "application/x-ndjson",
        };
        if (settings.apiKey.trim().length > 8) {
          headers["x-ai-api-key"] = settings.apiKey.trim();
        }

        const res = await fetch("/api/analyze", {
          method: "POST",
          headers,
          signal: controller.signal,
          body: JSON.stringify({
            projectName,
            files: extractedFiles,
            skippedFiles,
            warnings,
            provider: settings.provider,
            model: settings.model,
            ollamaUrl: settings.ollamaUrl,
            enableAi: overrideEnableAi ?? settings.useAiWhenAvailable,
            enableSca: settings.enableSca,
            enableLocalScanners: settings.enableLocalScanners,
            codingGuidelines: settings.codingGuidelines,
            customRules: settings.customRules,
          }),
        });

        if (!res.ok) {
          const errJson = (await res.json().catch(() => ({}))) as { error?: string };
          throw new Error(errJson.error || "Analysis failed.");
        }

        const reader = res.body?.getReader();
        if (!reader) {
          throw new Error("Streaming response unavailable.");
        }

        const decoder = new TextDecoder();
        let buffer = "";
        let finalReport: AuditReport | null = null;

        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          const lines = buffer.split("\n");
          buffer = lines.pop() ?? "";

          for (const line of lines) {
            if (!line.trim()) continue;
            const ev = JSON.parse(line) as StreamEvent;
            if (ev.type === "progress") {
              setScanStep(ev.step);
              setScanMessage(ev.message);
            } else if (ev.type === "static_complete") {
              setLiveStaticCount(ev.findings.length);
            } else if (ev.type === "sca_complete") {
              setLiveStaticCount((c) => c + ev.findings.length);
            } else if (ev.type === "ai_chunk_complete") {
              setScanMessage(
                `AI batch ${ev.chunkIndex}/${ev.totalChunks} done (${ev.findingsCount} deep findings)...`
              );
            } else if (ev.type === "complete") {
              finalReport = ev.report;
            } else if (ev.type === "error") {
              throw new Error(ev.error);
            }
          }
        }

        if (!finalReport) {
          throw new Error("Analysis stream ended without a report.");
        }

        setScanStep(4);
        setFiles(extractedFiles);
        setReport(finalReport);
        setSelectedFile(null);
        setSelectedSeverity("all");
        setSelectedCategory("all");
        setSearchQuery("");
        setSelectedFindingId(finalReport.findings[0]?.id ?? null);
        setViewTab(finalReport.findings.length > 0 ? "finding" : "architecture");
        pushHistory(finalReport, extractedFiles);

        setTimeout(() => {
          setPhase("results");
        }, 200);
      } catch (err) {
        if ((err as Error).name === "AbortError") {
          setError("Scan cancelled.");
          setPhase("upload");
          return;
        }
        setError(err instanceof Error ? err.message : "Failed to analyze project.");
        setPhase("upload");
      }
    },
    [settings, pushHistory]
  );

  const handleZipFile = async (file: File) => {
    setError(null);
    setScanProjectName(file.name.replace(/\.zip$/i, ""));
    setScanFileCount(0);
    setScanMessage("Extracting ZIP archive...");
    setScanStep(0);
    setPhase("scanning");

    try {
      const extracted = await extractProjectZip(file);
      setScanStep(1);
      await runAnalysis(
        extracted.projectName,
        extracted.files,
        extracted.skippedFiles,
        undefined,
        extracted.warnings
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not read ZIP file.");
      setPhase("upload");
    }
  };

  const handleGithubImport = async (url: string) => {
    setError(null);
    try {
      const headers: Record<string, string> = {
        "Content-Type": "application/json",
      };
      if (settings.githubToken?.trim().length > 10) {
        headers["x-github-token"] = settings.githubToken.trim();
      }
      const res = await fetch("/api/github", {
        method: "POST",
        headers,
        body: JSON.stringify({ url }),
      });
      const data = (await res.json()) as ExtractedZipResult & { error?: string };
      if (!res.ok) {
        throw new Error(data.error || "Failed to fetch GitHub repository.");
      }
      await runAnalysis(
        data.projectName,
        data.files,
        data.skippedFiles,
        undefined,
        data.warnings
      );
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Failed to import GitHub repository."
      );
    }
  };

  const handleRunDemo = async () => {
    const demoZip = await createDemoProjectFile();
    await handleZipFile(demoZip);
  };

  const handleDiffSubmit = async (diffText: string, label: string) => {
    setError(null);
    try {
      const parsed = parseUnifiedDiffToFiles(diffText);
      await runAnalysis(label, parsed.files, 0);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not parse diff text."
      );
    }
  };

  const updateFindings = (updater: (prev: Finding[]) => Finding[]) => {
    setReport((prev) => {
      if (!prev) return prev;
      const nextFindings = updater(prev.findings);
      return {
        ...prev,
        findings: nextFindings,
        counts: countBySeverity(nextFindings),
        scores: calculateScores(nextFindings),
      };
    });
  };

  const handleApplyFix = useCallback(
    (finding: Finding, customFixedCode?: string) => {
      const targetFile = files.find((f) => f.path === finding.file);
      if (!targetFile) {
        showPatchNotice("Source file unavailable for patching.");
        return;
      }

      const beforeContent = targetFile.content;
      const result = applyFindingPatch(targetFile, finding, customFixedCode);
      if (result.applied) {
        setFiles((prev) =>
          prev.map((f) =>
            f.path === targetFile.path
              ? {
                  ...f,
                  content: result.content,
                  lines: result.content.split(/\r?\n/).length,
                  size: result.content.length,
                }
              : f
          )
        );
        showPatchNotice(`Patched ${finding.file} — ready to verify or export`);
      } else {
        showPatchNotice(result.reason ?? "Marked fixed (copy snippet manually if needed).");
      }

      updateFindings((prev) =>
        prev.map((f) =>
          f.id === finding.id
            ? {
                ...f,
                status: "fixed",
                fixedCode: customFixedCode ?? f.fixedCode,
                prePatchFileContent: result.applied ? beforeContent : f.prePatchFileContent,
              }
            : f
        )
      );
    },
    [files, showPatchNotice]
  );

  const handleRevertFix = (finding: Finding) => {
    const targetFile = files.find((f) => f.path === finding.file);
    if (targetFile) {
      const res = revertFindingPatch(targetFile, finding);
      if (res.reverted) {
        setFiles((prev) =>
          prev.map((f) =>
            f.path === targetFile.path
              ? {
                  ...f,
                  content: res.content,
                  lines: res.content.split(/\r?\n/).length,
                  size: res.content.length,
                }
              : f
          )
        );
        showPatchNotice(`Reverted patch in ${finding.file}`);
      }
    }

    updateFindings((prev) =>
      prev.map((f) =>
        f.id === finding.id
          ? { ...f, status: "open", prePatchFileContent: undefined }
          : f
      )
    );
  };

  const handleApplyAllFixes = () => {
    if (!report) return;
    const { updatedFiles, patchedIds, snapshots } = applyMultiplePatches(
      files,
      report.findings
    );

    setFiles(updatedFiles);
    updateFindings((prev) =>
      prev.map((f) =>
        patchedIds.has(f.id)
          ? {
              ...f,
              status: "fixed",
              prePatchFileContent: snapshots.get(f.id),
            }
          : f
      )
    );
    showPatchNotice(
      patchedIds.size > 0
        ? `Applied ${patchedIds.size} fix${patchedIds.size === 1 ? "" : "es"} bottom-up.`
        : "No automatic patches could match cleanly — inspect fixes individually."
    );
  };

  const handleVerifyFixes = async () => {
    if (!report || files.length === 0) return;
    await runAnalysis(report.projectName, files, report.skippedFiles, false);
  };

  const handleToggleDismiss = (finding: Finding) => {
    updateFindings((prev) =>
      prev.map((f) =>
        f.id === finding.id
          ? { ...f, status: f.status === "dismissed" ? "open" : "dismissed" }
          : f
      )
    );
  };

  const filteredFindings = useMemo(() => {
    if (!report) return [];
    const q = searchQuery.trim().toLowerCase();
    return report.findings.filter((f) => {
      if (selectedFile && f.file !== selectedFile) return false;
      if (selectedSeverity !== "all" && f.severity !== selectedSeverity) return false;
      if (selectedCategory !== "all" && f.category !== selectedCategory) return false;
      if (q) {
        const hay = `${f.title} ${f.file} ${f.cwe ?? ""} ${f.owasp ?? ""} ${f.description}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [report, selectedFile, selectedSeverity, selectedCategory, searchQuery]);

  // j / k keyboard navigation across findings when not typing in an input
  useEffect(() => {
    if (phase !== "results" || settingsOpen || historyOpen) return;
    const onKey = (e: KeyboardEvent) => {
      const tag = (e.target as HTMLElement)?.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
      if (filteredFindings.length === 0) return;

      if (e.key === "j" || e.key === "ArrowDown") {
        e.preventDefault();
        const idx = filteredFindings.findIndex((f) => f.id === selectedFindingId);
        const next = filteredFindings[(idx + 1) % filteredFindings.length];
        if (next) {
          setSelectedFindingId(next.id);
          setViewTab("finding");
        }
      } else if (e.key === "k" || e.key === "ArrowUp") {
        e.preventDefault();
        const idx = filteredFindings.findIndex((f) => f.id === selectedFindingId);
        const prevIdx =
          idx <= 0 ? filteredFindings.length - 1 : idx - 1;
        const prev = filteredFindings[prevIdx];
        if (prev) {
          setSelectedFindingId(prev.id);
          setViewTab("finding");
        }
      } else if (e.key === "a" && report && selectedFindingId) {
        const target = report.findings.find((f) => f.id === selectedFindingId);
        if (
          target &&
          target.status === "open" &&
          Boolean(target.fixedCode) &&
          target.fixedCode.trim() !== target.originalCode.trim()
        ) {
          e.preventDefault();
          handleApplyFix(target);
        }
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [phase, settingsOpen, historyOpen, filteredFindings, selectedFindingId, report, handleApplyFix]);

  const activeFinding = useMemo(() => {
    if (!report || !selectedFindingId) return null;
    return report.findings.find((f) => f.id === selectedFindingId) ?? null;
  }, [report, selectedFindingId]);

  const activeFile = useMemo(() => {
    const targetPath = selectedFile ?? activeFinding?.file ?? null;
    if (!targetPath) return null;
    return files.find((f) => f.path === targetPath) ?? null;
  }, [files, selectedFile, activeFinding]);

  const fixedCount = report
    ? report.findings.filter((f) => f.status === "fixed").length
    : 0;
  const applicableCount = report
    ? report.findings.filter(
        (f) =>
          f.status === "open" &&
          Boolean(f.fixedCode) &&
          f.fixedCode.trim() !== f.originalCode.trim()
      ).length
    : 0;

  return (
    <div className="flex min-h-screen flex-col">
      <Header
        hasAiKey={hasAiKey}
        provider={settings.provider}
        theme={settings.theme}
        report={phase === "results" ? report : null}
        files={files}
        historyCount={history.length}
        onToggleTheme={() =>
          saveSettings({
            ...settings,
            theme: settings.theme === "dark" ? "light" : "dark",
          })
        }
        onOpenSettings={() => setSettingsOpen(true)}
        onOpenHistory={() => setHistoryOpen(true)}
        onNewScan={() => {
          abortRef.current?.abort();
          setPhase("upload");
          setError(null);
        }}
        onRescanWithAi={
          report && files.length > 0
            ? () => runAnalysis(report.projectName, files, report.skippedFiles, true)
            : undefined
        }
      />

      {phase === "upload" && (
        <UploadView
          hasAiKey={hasAiKey}
          error={error}
          onFileSelected={handleZipFile}
          onGithubImport={handleGithubImport}
          onDiffSubmit={handleDiffSubmit}
          onRunDemo={handleRunDemo}
          onOpenSettings={() => setSettingsOpen(true)}
        />
      )}

      {phase === "scanning" && (
        <ScanningView
          projectName={scanProjectName}
          currentStep={scanStep}
          statusMessage={scanMessage}
          fileCount={scanFileCount}
          liveStaticCount={liveStaticCount}
          useAi={hasAiKey && settings.useAiWhenAvailable}
          onCancel={() => abortRef.current?.abort()}
        />
      )}

      {phase === "results" && report && (
        <main className="flex flex-1 flex-col min-h-0">
          <SummaryStrip
            report={report}
            fixedCount={fixedCount}
            canVerifyFixes={files.length > 0}
            selectedSeverity={selectedSeverity}
            selectedCategory={selectedCategory}
            searchQuery={searchQuery}
            onSeverityChange={setSelectedSeverity}
            onCategoryChange={setSelectedCategory}
            onSearchChange={setSearchQuery}
            onOpenSettings={() => setSettingsOpen(true)}
            onApplyAllStatic={handleApplyAllFixes}
            onVerifyFixes={handleVerifyFixes}
            applicableCount={applicableCount}
          />

          <div className="grid flex-1 grid-cols-1 lg:grid-cols-[240px_320px_1fr] min-h-[600px] lg:h-[calc(100vh-225px)] overflow-hidden">
            <FileTree
              files={files}
              findings={report.findings}
              selectedFile={selectedFile}
              onSelectFile={(path) => {
                setSelectedFile(path);
                if (path) {
                  const firstHit = report.findings.find((f) => f.file === path);
                  if (firstHit) {
                    setSelectedFindingId(firstHit.id);
                    setViewTab("finding");
                  } else {
                    setViewTab("file");
                  }
                }
              }}
            />

            <FindingList
              findings={filteredFindings}
              selectedFindingId={selectedFindingId}
              onSelectFinding={(id) => {
                setSelectedFindingId(id);
                setViewTab("finding");
              }}
            />

            <FindingInspector
              key={activeFinding?.id ?? "none"}
              finding={activeFinding}
              activeFile={activeFile}
              allFiles={files}
              allFindings={report.findings}
              viewTab={viewTab}
              architectureNotes={report.architectureNotes}
              patchMessage={patchMessage}
              settings={settings}
              hasAiKey={hasAiKey}
              onChangeTab={setViewTab}
              onApplyFix={handleApplyFix}
              onRevertFix={handleRevertFix}
              onToggleDismiss={handleToggleDismiss}
              onSelectFinding={setSelectedFindingId}
            />
          </div>
        </main>
      )}

      <SettingsModal
        key={String(settingsOpen)}
        isOpen={settingsOpen}
        settings={settings}
        hasServerGeminiKey={hasServerGeminiKey}
        localScanners={localScanners}
        onSave={saveSettings}
        onClose={() => setSettingsOpen(false)}
      />

      <HistoryModal
        isOpen={historyOpen}
        items={history}
        currentReport={report}
        onSelect={(item) => {
          setReport(item.report);
          setFiles(item.files ?? []);
          setSelectedFile(null);
          setSelectedFindingId(item.report.findings[0]?.id ?? null);
          setViewTab("finding");
          setPhase("results");
        }}
        onDeleteItem={(id) => {
          deleteHistoryEntry(id);
          setHistory((prev) => prev.filter((i) => i.id !== id));
        }}
        onImportItems={(imported) => {
          for (const entry of imported) {
            saveHistoryEntry(entry);
          }
          setHistory((prev) => {
            const merged = [...imported, ...prev];
            const seen = new Set<string>();
            return merged
              .filter((e) => {
                if (seen.has(e.id)) return false;
                seen.add(e.id);
                return true;
              })
              .slice(0, 20);
          });
        }}
        onClear={() => {
          clearAllHistory();
          setHistory([]);
        }}
        onClose={() => setHistoryOpen(false)}
      />
    </div>
  );
}
