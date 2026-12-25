"use client";

import { useMemo, useState } from "react";
import { Check, Copy } from "lucide-react";
import { buildSplitDiff, buildUnifiedDiff } from "@/lib/diff-utils";
import { highlightLine, tokenClassName } from "@/lib/syntax-highlight";

type DiffMode = "split" | "unified" | "fixed";

interface DiffViewerProps {
  originalCode: string;
  fixedCode: string;
  lineStart: number;
}

function HighlightedText({ text }: { text: string }) {
  const tokens = highlightLine(text);
  return (
    <>
      {tokens.map((tok, i) => (
        <span key={i} className={tokenClassName(tok.kind)}>
          {tok.text}
        </span>
      ))}
    </>
  );
}

export function DiffViewer({
  originalCode,
  fixedCode,
  lineStart,
}: DiffViewerProps) {
  const [mode, setMode] = useState<DiffMode>("split");
  const [copied, setCopied] = useState(false);

  const splitRows = useMemo(
    () => buildSplitDiff(originalCode, fixedCode, lineStart),
    [originalCode, fixedCode, lineStart]
  );

  const unifiedRows = useMemo(
    () => buildUnifiedDiff(originalCode, fixedCode, lineStart),
    [originalCode, fixedCode, lineStart]
  );

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(fixedCode);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard blocked in restricted contexts
    }
  };

  return (
    <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)] overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-3 py-2">
        <div
          className="inline-flex rounded-md border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-0.5 text-xs"
          role="tablist"
          aria-label="Diff view mode"
        >
          {(
            [
              ["split", "Split"],
              ["unified", "Unified"],
              ["fixed", "Corrected Code"],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={mode === id}
              onClick={() => setMode(id)}
              className={`rounded px-2.5 py-1 transition-colors cursor-pointer ${
                mode === id
                  ? "bg-[var(--bg-hover)] text-[var(--text-primary)] font-medium"
                  : "text-[var(--text-muted)] hover:text-[var(--text-secondary)]"
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        <button
          type="button"
          onClick={handleCopy}
          className="inline-flex items-center gap-1.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-2.5 py-1 text-xs text-[var(--text-secondary)] hover:border-[var(--border-strong)] hover:text-[var(--text-primary)] transition-colors cursor-pointer"
        >
          {copied ? (
            <>
              <Check className="h-3.5 w-3.5 text-emerald-400" />
              Copied Fix
            </>
          ) : (
            <>
              <Copy className="h-3.5 w-3.5" />
              Copy Fix
            </>
          )}
        </button>
      </div>

      {mode === "split" && (
        <div className="overflow-x-auto">
          <table className="w-full border-collapse font-mono text-xs leading-5">
            <thead>
              <tr className="border-b border-[var(--border-subtle)] text-[10px] uppercase tracking-wider text-[var(--text-muted)]">
                <th className="w-10 bg-[var(--diff-rem-bg)] px-2 py-1 text-right font-medium">
                  #
                </th>
                <th className="w-[46%] bg-[var(--diff-rem-bg)] px-2 py-1 text-left font-medium text-[var(--diff-rem-fg)] border-r border-[var(--border-subtle)]">
                  Original
                </th>
                <th className="w-10 bg-[var(--diff-add-bg)] px-2 py-1 text-right font-medium">
                  #
                </th>
                <th className="w-[46%] bg-[var(--diff-add-bg)] px-2 py-1 text-left font-medium text-[var(--diff-add-fg)]">
                  Suggested Fix
                </th>
              </tr>
            </thead>
            <tbody>
              {splitRows.map((row, idx) => (
                <tr key={idx} className="align-top">
                  <td
                    className={`select-none px-2 py-0.5 text-right text-[var(--text-muted)] ${
                      row.left?.type === "removed" ? "bg-[var(--diff-rem-bg)]" : ""
                    }`}
                  >
                    {row.left?.lineNum ?? ""}
                  </td>
                  <td
                    className={`whitespace-pre px-2 py-0.5 border-r border-[var(--border-subtle)] ${
                      row.left?.type === "removed"
                        ? "bg-[var(--diff-rem-bg)] text-[var(--diff-rem-fg)]"
                        : "text-[var(--text-primary)]"
                    }`}
                  >
                    {row.left ? <HighlightedText text={row.left.content} /> : " "}
                  </td>
                  <td
                    className={`select-none px-2 py-0.5 text-right text-[var(--text-muted)] ${
                      row.right?.type === "added" ? "bg-[var(--diff-add-bg)]" : ""
                    }`}
                  >
                    {row.right?.lineNum ?? ""}
                  </td>
                  <td
                    className={`whitespace-pre px-2 py-0.5 ${
                      row.right?.type === "added"
                        ? "bg-[var(--diff-add-bg)] text-[var(--diff-add-fg)]"
                        : "text-[var(--text-primary)]"
                    }`}
                  >
                    {row.right ? <HighlightedText text={row.right.content} /> : " "}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {mode === "unified" && (
        <div className="overflow-x-auto">
          <table className="w-full border-collapse font-mono text-xs leading-5">
            <tbody>
              {unifiedRows.map((row, idx) => {
                const bg =
                  row.type === "removed"
                    ? "bg-[var(--diff-rem-bg)] text-[var(--diff-rem-fg)]"
                    : row.type === "added"
                      ? "bg-[var(--diff-add-bg)] text-[var(--diff-add-fg)]"
                      : "text-[var(--text-primary)]";
                const marker =
                  row.type === "removed" ? "−" : row.type === "added" ? "+" : " ";
                return (
                  <tr key={idx} className={bg}>
                    <td className="w-10 select-none px-2 py-0.5 text-right text-[var(--text-muted)]">
                      {row.oldLine ?? ""}
                    </td>
                    <td className="w-10 select-none px-2 py-0.5 text-right text-[var(--text-muted)] border-r border-[var(--border-subtle)]">
                      {row.newLine ?? ""}
                    </td>
                    <td className="w-6 select-none px-1.5 py-0.5 text-center font-semibold">
                      {marker}
                    </td>
                    <td className="whitespace-pre pr-3 py-0.5">
                      <HighlightedText text={row.content} />
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {mode === "fixed" && (
        <pre className="overflow-x-auto p-3 font-mono text-xs leading-5 text-[var(--diff-add-fg)] bg-[var(--diff-add-bg)]">
          {fixedCode}
        </pre>
      )}
    </div>
  );
}
