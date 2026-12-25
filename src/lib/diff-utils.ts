import { diffLines } from "diff";
import type { Finding, ProjectFile } from "@/types/audit";

export interface UnifiedDiffLine {
  type: "context" | "removed" | "added";
  oldLine?: number;
  newLine?: number;
  content: string;
}

export interface SplitDiffRow {
  left?: { lineNum: number; content: string; type: "context" | "removed" };
  right?: { lineNum: number; content: string; type: "context" | "added" };
}

export function buildUnifiedDiff(
  original: string,
  fixed: string,
  startLine = 1
): UnifiedDiffLine[] {
  const parts = diffLines(original ?? "", fixed ?? "");
  const rows: UnifiedDiffLine[] = [];
  let oldNum = Math.max(1, startLine);
  let newNum = Math.max(1, startLine);

  for (const part of parts) {
    const rawLines = part.value.split(/\r?\n/);
    if (rawLines.length > 0 && rawLines[rawLines.length - 1] === "") {
      rawLines.pop();
    }
    for (const content of rawLines) {
      if (part.added) {
        rows.push({ type: "added", newLine: newNum++, content });
      } else if (part.removed) {
        rows.push({ type: "removed", oldLine: oldNum++, content });
      } else {
        rows.push({
          type: "context",
          oldLine: oldNum++,
          newLine: newNum++,
          content,
        });
      }
    }
  }

  return rows;
}

export function buildSplitDiff(
  original: string,
  fixed: string,
  startLine = 1
): SplitDiffRow[] {
  const unified = buildUnifiedDiff(original, fixed, startLine);
  const rows: SplitDiffRow[] = [];

  let i = 0;
  while (i < unified.length) {
    const cur = unified[i];
    if (cur.type === "context") {
      rows.push({
        left: { lineNum: cur.oldLine ?? 1, content: cur.content, type: "context" },
        right: { lineNum: cur.newLine ?? 1, content: cur.content, type: "context" },
      });
      i++;
      continue;
    }

    const removed: UnifiedDiffLine[] = [];
    while (i < unified.length && unified[i].type === "removed") {
      removed.push(unified[i]);
      i++;
    }
    const added: UnifiedDiffLine[] = [];
    while (i < unified.length && unified[i].type === "added") {
      added.push(unified[i]);
      i++;
    }

    const maxLen = Math.max(removed.length, added.length);
    for (let j = 0; j < maxLen; j++) {
      const rem = removed[j];
      const add = added[j];
      rows.push({
        left: rem
          ? { lineNum: rem.oldLine ?? 1, content: rem.content, type: "removed" }
          : undefined,
        right: add
          ? { lineNum: add.newLine ?? 1, content: add.content, type: "added" }
          : undefined,
      });
    }
  }

  return rows;
}

/**
 * Applies a single finding's suggested (or user-edited) fix into the virtual ProjectFile content.
 */
export function applyFindingPatch(
  file: ProjectFile,
  finding: Finding,
  customFixedCode?: string
): { content: string; applied: boolean; reason?: string } {
  const originalSnippet = finding.originalCode?.trim();
  const fixedSnippet = customFixedCode ?? finding.fixedCode;

  if (!fixedSnippet || !originalSnippet) {
    return {
      content: file.content,
      applied: false,
      reason: "Finding does not contain an auto-applicable patch.",
    };
  }

  if (fixedSnippet.trim() === originalSnippet) {
    return {
      content: file.content,
      applied: false,
      reason: "Suggested fix is identical to the original line (manual upgrade needed).",
    };
  }

  if (file.content.includes(finding.originalCode)) {
    const next = file.content.replace(finding.originalCode, fixedSnippet);
    return { content: next, applied: true };
  }

  const normalizedFile = file.content.replace(/\r\n/g, "\n");
  const normalizedOrig = finding.originalCode.replace(/\r\n/g, "\n");
  if (normalizedFile.includes(normalizedOrig)) {
    const next = normalizedFile.replace(
      normalizedOrig,
      fixedSnippet.replace(/\r\n/g, "\n")
    );
    return { content: next, applied: true };
  }

  const lines = normalizedFile.split("\n");
  const startIdx = Math.max(0, finding.lineStart - 1);
  const endIdx = Math.min(lines.length, finding.lineEnd);
  if (startIdx < endIdx && endIdx - startIdx <= 40) {
    const replacementLines = fixedSnippet.replace(/\r\n/g, "\n").split("\n");
    const updated = [
      ...lines.slice(0, startIdx),
      ...replacementLines,
      ...lines.slice(endIdx),
    ].join("\n");
    return { content: updated, applied: true };
  }

  return {
    content: file.content,
    applied: false,
    reason: "Could not locate matching lines (file may have already been patched).",
  };
}

/**
 * Reverts a previously applied patch using the stored prePatchFileContent or reverse snippet replacement.
 */
export function revertFindingPatch(
  file: ProjectFile,
  finding: Finding
): { content: string; reverted: boolean } {
  if (finding.prePatchFileContent !== undefined) {
    return { content: finding.prePatchFileContent, reverted: true };
  }
  if (finding.fixedCode && finding.originalCode && file.content.includes(finding.fixedCode)) {
    return {
      content: file.content.replace(finding.fixedCode, finding.originalCode),
      reverted: true,
    };
  }
  return { content: file.content, reverted: false };
}

/**
 * Applies multiple findings to a set of files safely by sorting patches bottom-up
 * (descending lineStart) per file so earlier line numbers never shift.
 */
export function applyMultiplePatches(
  files: ProjectFile[],
  findings: Finding[]
): {
  updatedFiles: ProjectFile[];
  patchedIds: Set<string>;
  snapshots: Map<string, string>;
} {
  const fileMap = new Map(files.map((f) => [f.path, { ...f }]));
  const patchedIds = new Set<string>();
  const snapshots = new Map<string, string>();

  const candidates = findings
    .filter(
      (f) =>
        f.status === "open" &&
        Boolean(f.fixedCode) &&
        f.fixedCode.trim() !== f.originalCode.trim()
    )
    .sort((a, b) => {
      if (a.file !== b.file) return a.file.localeCompare(b.file);
      return b.lineStart - a.lineStart; // bottom-up!
    });

  for (const finding of candidates) {
    const target = fileMap.get(finding.file);
    if (!target) continue;
    const before = target.content;
    const res = applyFindingPatch(target, finding);
    if (res.applied) {
      snapshots.set(finding.id, before);
      fileMap.set(target.path, {
        ...target,
        content: res.content,
        lines: res.content.split(/\r?\n/).length,
        size: res.content.length,
      });
      patchedIds.add(finding.id);
    }
  }

  return {
    updatedFiles: Array.from(fileMap.values()),
    patchedIds,
    snapshots,
  };
}
