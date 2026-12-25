"use client";

import type { Finding, ProjectFile } from "@/types/audit";
import { highlightLine, tokenClassName } from "@/lib/syntax-highlight";
import { severityDotClass } from "./badges";

interface CodeViewerProps {
  file: ProjectFile;
  findings: Finding[];
  onSelectFinding: (findingId: string) => void;
}

export function CodeViewer({
  file,
  findings,
  onSelectFinding,
}: CodeViewerProps) {
  const lines = file.content.split(/\r?\n/);

  const lineFindingMap = new Map<number, Finding[]>();
  for (const f of findings) {
    if (f.file !== file.path || f.status === "dismissed") continue;
    for (let ln = f.lineStart; ln <= f.lineEnd; ln++) {
      const list = lineFindingMap.get(ln) ?? [];
      list.push(f);
      lineFindingMap.set(ln, list);
    }
  }

  return (
    <div className="flex flex-col h-full rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)] overflow-hidden">
      <div className="flex items-center justify-between border-b border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-3 py-2 text-xs">
        <span className="font-mono text-[var(--text-primary)] truncate">
          {file.path}
        </span>
        <span className="text-[var(--text-muted)] shrink-0 ml-2">
          {file.language} · {file.lines} lines
        </span>
      </div>

      <div className="flex-1 overflow-auto">
        <table className="w-full border-collapse font-mono text-xs leading-5">
          <tbody>
            {lines.map((content, idx) => {
              const lineNum = idx + 1;
              const hits = lineFindingMap.get(lineNum) ?? [];
              const primaryHit = hits[0];
              const isFlagged = Boolean(primaryHit && primaryHit.status === "open");
              const tokens = highlightLine(content);

              return (
                <tr
                  key={lineNum}
                  onClick={() => primaryHit && onSelectFinding(primaryHit.id)}
                  className={
                    isFlagged
                      ? "bg-rose-500/8 hover:bg-rose-500/14 cursor-pointer"
                      : "hover:bg-[var(--bg-hover)]/40"
                  }
                >
                  <td className="w-12 select-none px-2 py-0.5 text-right text-[var(--text-muted)] border-r border-[var(--border-subtle)]">
                    <span className="inline-flex items-center justify-end gap-1.5">
                      {primaryHit && (
                        <span
                          className={`h-2 w-2 rounded-full ${
                            primaryHit.status === "fixed"
                              ? "bg-emerald-400"
                              : severityDotClass(primaryHit.severity)
                          }`}
                          title={primaryHit.title}
                        />
                      )}
                      {lineNum}
                    </span>
                  </td>
                  <td className="whitespace-pre px-3 py-0.5 text-[var(--text-secondary)]">
                    {tokens.map((tok, tIdx) => (
                      <span key={tIdx} className={tokenClassName(tok.kind)}>
                        {tok.text}
                      </span>
                    ))}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
