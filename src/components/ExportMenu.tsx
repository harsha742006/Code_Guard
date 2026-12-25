"use client";

import { useEffect, useRef, useState } from "react";
import {
  ChevronDown,
  Download,
  FileArchive,
  FileCode,
  FileJson,
  FileText,
  Printer,
  ShieldCheck,
  Workflow,
} from "lucide-react";
import type { AuditReport, ProjectFile } from "@/types/audit";
import { buildPatchedZipBlob } from "@/lib/zip-handler";
import {
  generateGitHubWorkflowYaml,
  generateHtmlReport,
  generateMarkdownReport,
  generateSarifReport,
  openPrintableReport,
  triggerFileDownload,
} from "@/lib/report-export";

interface ExportMenuProps {
  report: AuditReport;
  files: ProjectFile[];
}

export function ExportMenu({ report, files }: ExportMenuProps) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const onDocClick = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    document.addEventListener("mousedown", onDocClick);
    return () => document.removeEventListener("mousedown", onDocClick);
  }, []);

  const slug = report.projectName.replace(/[^a-zA-Z0-9-_]/g, "-");

  const handlePatchedZip = async () => {
    setBusy(true);
    try {
      const md = generateMarkdownReport(report);
      const blob = await buildPatchedZipBlob(slug, files, md);
      triggerFileDownload(blob, `${slug}-patched.zip`, "application/zip");
      setOpen(false);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div ref={ref} className="relative">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        disabled={busy}
        className="inline-flex items-center gap-1.5 rounded-md bg-emerald-500 px-2.5 py-1.5 text-xs font-medium text-slate-950 hover:bg-emerald-400 transition-colors cursor-pointer disabled:opacity-60"
        aria-haspopup="menu"
        aria-expanded={open}
      >
        <Download className="h-3.5 w-3.5" aria-hidden="true" />
        <span>{busy ? "Packing..." : "Export"}</span>
        <ChevronDown className="h-3 w-3" aria-hidden="true" />
      </button>

      {open && (
        <div
          role="menu"
          className="absolute right-0 mt-1.5 w-64 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-elevated)] p-1.5 shadow-xl z-40"
        >
          {files.length > 0 && (
            <button
              type="button"
              role="menuitem"
              onClick={handlePatchedZip}
              className="flex w-full items-start gap-2.5 rounded-md px-2.5 py-2 text-left text-xs hover:bg-[var(--bg-hover)] cursor-pointer"
            >
              <FileArchive className="mt-0.5 h-4 w-4 text-emerald-400 shrink-0" />
              <div>
                <div className="font-medium text-[var(--text-primary)]">
                  Download Patched ZIP
                </div>
                <div className="text-[11px] text-[var(--text-muted)]">
                  Includes applied fixes + report
                </div>
              </div>
            </button>
          )}

          <button
            type="button"
            role="menuitem"
            onClick={() => {
              triggerFileDownload(
                generateMarkdownReport(report),
                `${slug}-audit-report.md`,
                "text/markdown"
              );
              setOpen(false);
            }}
            className="flex w-full items-center gap-2.5 rounded-md px-2.5 py-2 text-left text-xs text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)] cursor-pointer"
          >
            <FileText className="h-4 w-4 text-sky-400 shrink-0" />
            Markdown Report (.md)
          </button>

          <button
            type="button"
            role="menuitem"
            onClick={() => {
              triggerFileDownload(
                generateHtmlReport(report),
                `${slug}-audit-report.html`,
                "text/html"
              );
              setOpen(false);
            }}
            className="flex w-full items-center gap-2.5 rounded-md px-2.5 py-2 text-left text-xs text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)] cursor-pointer"
          >
            <FileCode className="h-4 w-4 text-amber-400 shrink-0" />
            Standalone HTML Report (.html)
          </button>

          <button
            type="button"
            role="menuitem"
            onClick={() => {
              openPrintableReport(report);
              setOpen(false);
            }}
            className="flex w-full items-center gap-2.5 rounded-md px-2.5 py-2 text-left text-xs text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)] cursor-pointer"
          >
            <Printer className="h-4 w-4 text-slate-300 shrink-0" />
            Print / Save as PDF
          </button>

          <button
            type="button"
            role="menuitem"
            onClick={() => {
              triggerFileDownload(
                generateSarifReport(report),
                `${slug}-codeguard.sarif.json`,
                "application/sarif+json"
              );
              setOpen(false);
            }}
            className="flex w-full items-center gap-2.5 rounded-md px-2.5 py-2 text-left text-xs text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)] cursor-pointer"
          >
            <ShieldCheck className="h-4 w-4 text-emerald-500 shrink-0" />
            SARIF 2.1.0 (GitHub / VS Code)
          </button>

          <button
            type="button"
            role="menuitem"
            onClick={() => {
              triggerFileDownload(
                generateGitHubWorkflowYaml(report.projectName),
                "codeguard.yml",
                "text/yaml"
              );
              setOpen(false);
            }}
            className="flex w-full items-center gap-2.5 rounded-md px-2.5 py-2 text-left text-xs text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)] cursor-pointer"
          >
            <Workflow className="h-4 w-4 text-sky-500 shrink-0" />
            GitHub Actions CI (.yml)
          </button>

          <button
            type="button"
            role="menuitem"
            onClick={() => {
              triggerFileDownload(
                JSON.stringify(report, null, 2),
                `${slug}-audit-report.json`,
                "application/json"
              );
              setOpen(false);
            }}
            className="flex w-full items-center gap-2.5 rounded-md px-2.5 py-2 text-left text-xs text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)] cursor-pointer"
          >
            <FileJson className="h-4 w-4 text-slate-400 shrink-0" />
            Raw JSON Findings (.json)
          </button>
        </div>
      )}
    </div>
  );
}
