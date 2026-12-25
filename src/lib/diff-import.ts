import { detectLanguage } from "@/lib/zip-handler";
import type { ProjectFile } from "@/types/audit";

/**
 * Parses a unified `git diff` / `.patch` string into virtual ProjectFile entries
 * containing the resulting post-patch lines (+ and context lines) so CodeGuard
 * can review PR diffs just like CodeRabbit.
 */
export function parseUnifiedDiffToFiles(diffText: string): {
  files: ProjectFile[];
  addedLines: number;
  removedLines: number;
} {
  const normalized = diffText.replace(/\r\n/g, "\n").trim();
  if (!normalized) {
    throw new Error("Paste a non-empty unified git diff or upload a .patch file.");
  }

  const lines = normalized.split("\n");
  const fileBuckets = new Map<string, string[]>();
  let currentPath: string | null = null;
  let addedLines = 0;
  let removedLines = 0;
  let sawDiffHeader = false;

  for (const line of lines) {
    // Handle `diff --git a/path b/path`
    const gitHeader = line.match(/^diff --git a\/.+ b\/(.+)$/);
    if (gitHeader) {
      sawDiffHeader = true;
      currentPath = gitHeader[1].trim();
      if (!fileBuckets.has(currentPath)) {
        fileBuckets.set(currentPath, []);
      }
      continue;
    }

    // Handle `+++ b/path`
    const plusHeader = line.match(/^\+\+\+\s+(?:b\/)?(.+)$/);
    if (plusHeader) {
      sawDiffHeader = true;
      const target = plusHeader[1].trim();
      if (target !== "/dev/null") {
        currentPath = target;
        if (!fileBuckets.has(currentPath)) {
          fileBuckets.set(currentPath, []);
        }
      }
      continue;
    }

    if (
      line.startsWith("--- ") ||
      line.startsWith("index ") ||
      line.startsWith("new file mode") ||
      line.startsWith("deleted file mode") ||
      line.startsWith("@@ ")
    ) {
      if (line.startsWith("@@ ")) sawDiffHeader = true;
      continue;
    }

    if (!currentPath) continue;

    if (line.startsWith("+")) {
      addedLines++;
      fileBuckets.get(currentPath)?.push(line.slice(1));
    } else if (line.startsWith("-")) {
      removedLines++;
    } else if (line.startsWith(" ")) {
      fileBuckets.get(currentPath)?.push(line.slice(1));
    } else if (line === "\\ No newline at end of file") {
      continue;
    }
  }

  // Fallback: if the user pasted raw code without diff headers, review it as a single snippet file
  if (!sawDiffHeader || fileBuckets.size === 0) {
    const content = normalized;
    return {
      files: [
        {
          path: "pasted-snippet.txt",
          content,
          language: detectSnippetLanguage(content),
          size: content.length,
          lines: content.split("\n").length,
        },
      ],
      addedLines: content.split("\n").length,
      removedLines: 0,
    };
  }

  const files: ProjectFile[] = [];
  for (const [path, contentLines] of fileBuckets.entries()) {
    const content = contentLines.join("\n");
    if (!content.trim()) continue;
    files.push({
      path,
      content,
      language: detectLanguage(path),
      size: content.length,
      lines: contentLines.length,
    });
  }

  if (files.length === 0) {
    throw new Error("No added or modified source lines were found in this diff.");
  }

  return { files, addedLines, removedLines };
}

function detectSnippetLanguage(code: string): string {
  if (/\bdef\s+\w+\s*\(|^\s*import\s+\w+\s*$/m.test(code)) return "Python";
  if (/\bfunc\s+\w+\s*\(|package\s+\w+/.test(code)) return "Go";
  if (/\b(?:interface|type)\s+\w+\s*[{=]|:\s*(?:string|number|boolean)\b/.test(code)) {
    return "TypeScript";
  }
  if (/\b(?:const|let|var|function|require)\b/.test(code)) return "JavaScript";
  if (/\b(?:SELECT|INSERT|UPDATE|DELETE)\b/i.test(code)) return "SQL";
  return "Text";
}
