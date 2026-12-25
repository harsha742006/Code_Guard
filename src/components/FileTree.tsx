"use client";

import { useMemo, useState } from "react";
import { ChevronDown, ChevronRight, FileCode2, Folder, FolderOpen } from "lucide-react";
import type { Finding, ProjectFile } from "@/types/audit";
import { highestSeverity } from "@/lib/scoring";
import { severityDotClass } from "./badges";

interface FileTreeProps {
  files: ProjectFile[];
  findings: Finding[];
  selectedFile: string | null;
  onSelectFile: (path: string | null) => void;
}

interface TreeNode {
  name: string;
  path: string;
  isDir: boolean;
  children: TreeNode[];
  file?: ProjectFile;
}

function buildTree(files: ProjectFile[]): TreeNode[] {
  const root: TreeNode[] = [];

  for (const file of files) {
    const parts = file.path.split("/").filter(Boolean);
    let currentLevel = root;
    let accumPath = "";

    for (let i = 0; i < parts.length; i++) {
      const part = parts[i];
      accumPath = accumPath ? `${accumPath}/${part}` : part;
      const isLast = i === parts.length - 1;

      let existing = currentLevel.find(
        (n) => n.name === part && n.isDir === !isLast
      );
      if (!existing) {
        existing = {
          name: part,
          path: accumPath,
          isDir: !isLast,
          children: [],
          file: isLast ? file : undefined,
        };
        currentLevel.push(existing);
      }
      currentLevel = existing.children;
    }
  }

  const sortNodes = (nodes: TreeNode[]): TreeNode[] => {
    nodes.sort((a, b) => {
      if (a.isDir !== b.isDir) return a.isDir ? -1 : 1;
      return a.name.localeCompare(b.name);
    });
    for (const n of nodes) {
      if (n.isDir) sortNodes(n.children);
    }
    return nodes;
  };

  return sortNodes(root);
}

export function FileTree({
  files,
  findings,
  selectedFile,
  onSelectFile,
}: FileTreeProps) {
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set());

  const byFile = useMemo(() => {
    const map = new Map<string, Finding[]>();
    for (const f of findings) {
      const list = map.get(f.file) ?? [];
      list.push(f);
      map.set(f.file, list);
    }
    return map;
  }, [findings]);

  const tree = useMemo(() => buildTree(files), [files]);
  const totalOpen = findings.filter((f) => f.status === "open").length;

  const toggleDir = (dirPath: string) => {
    setCollapsed((prev) => {
      const next = new Set(prev);
      if (next.has(dirPath)) next.delete(dirPath);
      else next.add(dirPath);
      return next;
    });
  };

  const countOpenInSubtree = (node: TreeNode): number => {
    if (!node.isDir) {
      return (byFile.get(node.path) ?? []).filter((f) => f.status === "open")
        .length;
    }
    return node.children.reduce((acc, c) => acc + countOpenInSubtree(c), 0);
  };

  const renderNode = (node: TreeNode, depth: number) => {
    const padLeft = 8 + depth * 12;

    if (node.isDir) {
      const isClosed = collapsed.has(node.path);
      const openCount = countOpenInSubtree(node);
      return (
        <div key={node.path}>
          <button
            type="button"
            onClick={() => toggleDir(node.path)}
            style={{ paddingLeft: `${padLeft}px` }}
            className="flex w-full items-center justify-between gap-1.5 rounded-md pr-2 py-1 text-left text-xs text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] cursor-pointer"
          >
            <span className="flex items-center gap-1 min-w-0">
              {isClosed ? (
                <ChevronRight className="h-3 w-3 shrink-0 text-[var(--text-muted)]" />
              ) : (
                <ChevronDown className="h-3 w-3 shrink-0 text-[var(--text-muted)]" />
              )}
              <Folder className="h-3.5 w-3.5 shrink-0 text-amber-400/75" />
              <span className="truncate font-mono text-[11px]">{node.name}</span>
            </span>
            {openCount > 0 && (
              <span className="rounded bg-[var(--bg-canvas)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--text-muted)]">
                {openCount}
              </span>
            )}
          </button>
          {!isClosed && node.children.map((c) => renderNode(c, depth + 1))}
        </div>
      );
    }

    const hits = byFile.get(node.path) ?? [];
    const openHits = hits.filter((h) => h.status === "open");
    const sev = highestSeverity(hits);
    const isSelected = selectedFile === node.path;

    return (
      <button
        key={node.path}
        type="button"
        onClick={() => onSelectFile(node.path)}
        style={{ paddingLeft: `${padLeft + 14}px` }}
        className={`flex w-full items-center justify-between gap-2 rounded-md pr-2 py-1 text-left text-xs transition-colors cursor-pointer ${
          isSelected
            ? "bg-[var(--bg-hover)] text-[var(--text-primary)] font-medium"
            : "text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]"
        }`}
        title={node.path}
      >
        <span className="flex items-center gap-1.5 min-w-0">
          <FileCode2
            className="h-3.5 w-3.5 shrink-0 text-[var(--text-muted)]"
            aria-hidden="true"
          />
          <span className="truncate font-mono text-[11px]">{node.name}</span>
        </span>

        {openHits.length > 0 ? (
          <span className="inline-flex shrink-0 items-center gap-1 rounded bg-[var(--bg-canvas)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--text-primary)]">
            {sev && (
              <span
                className={`h-1.5 w-1.5 rounded-full ${severityDotClass(sev)}`}
              />
            )}
            {openHits.length}
          </span>
        ) : hits.length > 0 ? (
          <span className="shrink-0 font-mono text-[10px] text-emerald-400">
            ✓
          </span>
        ) : null}
      </button>
    );
  };

  return (
    <aside className="flex flex-col border-r border-[var(--border-subtle)] bg-[var(--bg-surface)] min-h-0">
      <div className="flex items-center justify-between border-b border-[var(--border-subtle)] px-3 py-2 text-[11px] font-medium uppercase tracking-wider text-[var(--text-muted)]">
        <span className="inline-flex items-center gap-1.5">
          <FolderOpen className="h-3.5 w-3.5" aria-hidden="true" />
          Files ({files.length})
        </span>
      </div>

      <div className="flex-1 overflow-y-auto p-1.5 space-y-0.5">
        <button
          type="button"
          onClick={() => onSelectFile(null)}
          className={`flex w-full items-center justify-between rounded-md px-2 py-1.5 text-left text-xs transition-colors cursor-pointer ${
            selectedFile === null
              ? "bg-[var(--bg-hover)] text-[var(--text-primary)] font-medium"
              : "text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]"
          }`}
        >
          <span>All project findings</span>
          <span className="rounded bg-[var(--bg-canvas)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--text-muted)]">
            {totalOpen}
          </span>
        </button>

        {tree.map((node) => renderNode(node, 0))}
      </div>
    </aside>
  );
}
