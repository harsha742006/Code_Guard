import JSZip from "jszip";
import type { LanguageStat, ProjectFile } from "@/types/audit";

export const MAX_ZIP_BYTES = 100 * 1024 * 1024; // 100 MB compressed
export const MAX_TOTAL_UNCOMPRESSED_BYTES = 250 * 1024 * 1024; // 250 MB total uncompressed zip-bomb guard
export const MAX_FILES = 1000;
export const MAX_FILE_BYTES = 1024 * 1024; // 1 MB per source file
export const MAX_LOCKFILE_BYTES = 5 * 1024 * 1024; // 5 MB per SCA lockfile

const IGNORED_DIRS = new Set([
  "node_modules",
  ".git",
  ".hg",
  ".svn",
  ".next",
  ".nuxt",
  ".turbo",
  ".cache",
  "dist",
  "build",
  "out",
  "coverage",
  "__pycache__",
  ".venv",
  "venv",
  "env",
  "vendor",
  "target",
  ".idea",
  ".vscode",
  "bin",
  "obj",
  ".gradle",
]);

const IGNORED_FILES = new Set([
  ".ds_store",
  "thumbs.db",
]);

export const SCA_LOCKFILES = new Set([
  "package-lock.json",
  "yarn.lock",
  "pnpm-lock.yaml",
  "poetry.lock",
  "cargo.lock",
  "composer.lock",
  "gemfile.lock",
]);

const BINARY_EXTENSIONS = new Set([
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".webp",
  ".ico",
  ".bmp",
  ".svgz",
  ".woff",
  ".woff2",
  ".ttf",
  ".otf",
  ".eot",
  ".mp3",
  ".mp4",
  ".wav",
  ".avi",
  ".mov",
  ".pdf",
  ".zip",
  ".tar",
  ".gz",
  ".7z",
  ".rar",
  ".exe",
  ".dll",
  ".so",
  ".dylib",
  ".class",
  ".jar",
  ".war",
  ".pyc",
  ".pyo",
  ".sqlite",
  ".db",
  ".wasm",
  ".min.js",
  ".min.css",
  ".map",
]);

const EXTENSION_LANGUAGE_MAP: Record<string, string> = {
  ".ts": "TypeScript",
  ".tsx": "TypeScript",
  ".mts": "TypeScript",
  ".cts": "TypeScript",
  ".js": "JavaScript",
  ".jsx": "JavaScript",
  ".mjs": "JavaScript",
  ".cjs": "JavaScript",
  ".py": "Python",
  ".java": "Java",
  ".kt": "Kotlin",
  ".kts": "Kotlin",
  ".go": "Go",
  ".rs": "Rust",
  ".c": "C",
  ".h": "C",
  ".cpp": "C++",
  ".cc": "C++",
  ".cxx": "C++",
  ".hpp": "C++",
  ".cs": "C#",
  ".php": "PHP",
  ".rb": "Ruby",
  ".swift": "Swift",
  ".scala": "Scala",
  ".dart": "Dart",
  ".sql": "SQL",
  ".html": "HTML",
  ".htm": "HTML",
  ".css": "CSS",
  ".scss": "SCSS",
  ".sass": "SCSS",
  ".less": "CSS",
  ".vue": "Vue",
  ".svelte": "Svelte",
  ".sh": "Shell",
  ".bash": "Shell",
  ".zsh": "Shell",
  ".ps1": "PowerShell",
  ".json": "JSON",
  ".yaml": "YAML",
  ".yml": "YAML",
  ".toml": "TOML",
  ".xml": "XML",
  ".ini": "Config",
  ".env": "Env",
  ".conf": "Config",
  ".tf": "Terraform",
  ".hcl": "Terraform",
  ".graphql": "GraphQL",
  ".gql": "GraphQL",
  ".md": "Markdown",
  ".txt": "Text",
};

export function detectLanguage(filePath: string): string {
  const lower = filePath.toLowerCase();
  const base = lower.split("/").pop() ?? lower;
  if (base === "dockerfile" || base.startsWith("dockerfile.")) return "Dockerfile";
  if (base === "makefile") return "Makefile";
  if (base.startsWith(".env")) return "Env";
  if (base === "docker-compose.yml" || base === "docker-compose.yaml") return "YAML";

  const dotIdx = base.lastIndexOf(".");
  if (dotIdx !== -1) {
    const ext = base.slice(dotIdx);
    if (EXTENSION_LANGUAGE_MAP[ext]) return EXTENSION_LANGUAGE_MAP[ext];
  }
  return "Text";
}

export function sanitizeZipPath(rawPath: string): string | null {
  const normalized = rawPath.replace(/\\/g, "/").replace(/^\/+/, "");
  if (!normalized || normalized.includes("\0")) return null;
  const parts = normalized.split("/").filter((p) => p.length > 0 && p !== ".");
  if (parts.some((p) => p === "..")) return null;
  if (/^[a-zA-Z]:/.test(normalized)) return null;
  return parts.join("/");
}

function shouldSkipPath(filePath: string): boolean {
  const lower = filePath.toLowerCase();
  const parts = lower.split("/");
  const base = parts[parts.length - 1] ?? "";

  if (parts.slice(0, -1).some((dir) => IGNORED_DIRS.has(dir))) return true;
  if (IGNORED_FILES.has(base)) return true;
  if (base.endsWith(".min.js") || base.endsWith(".min.css") || base.endsWith(".map")) {
    return true;
  }

  const dotIdx = base.lastIndexOf(".");
  if (dotIdx !== -1) {
    const ext = base.slice(dotIdx);
    if (BINARY_EXTENSIONS.has(ext)) return true;
  }
  return false;
}

function looksBinary(text: string): boolean {
  const sample = text.slice(0, 2048);
  if (sample.includes("\0")) return true;
  let weird = 0;
  for (let i = 0; i < sample.length; i++) {
    const code = sample.charCodeAt(i);
    if (code < 9 || (code > 13 && code < 32)) weird++;
  }
  return sample.length > 0 && weird / sample.length > 0.05;
}

function stripCommonRoot(paths: string[]): string {
  if (paths.length === 0) return "";
  const split = paths.map((p) => p.split("/"));
  const first = split[0][0];
  if (split.every((parts) => parts.length > 1 && parts[0] === first)) {
    return first + "/";
  }
  return "";
}

export interface ExtractedZipResult {
  projectName: string;
  files: ProjectFile[];
  skippedFiles: number;
  warnings: string[];
}

export async function extractProjectZipBuffer(
  buffer: ArrayBuffer | Uint8Array,
  projectNameRaw: string
): Promise<ExtractedZipResult> {
  const byteLength =
    buffer instanceof ArrayBuffer ? buffer.byteLength : buffer.byteLength;
  if (byteLength > MAX_ZIP_BYTES) {
    throw new Error(
      `Archive exceeds the ${(MAX_ZIP_BYTES / (1024 * 1024)).toFixed(0)} MB limit.`
    );
  }

  const zip = await JSZip.loadAsync(buffer);
  const warnings: string[] = [];
  let skippedFiles = 0;
  let totalUncompressedBytes = 0;

  const entries = Object.values(zip.files).filter((e) => !e.dir);
  const safePaths: { entry: JSZip.JSZipObject; path: string }[] = [];

  for (const entry of entries) {
    const clean = sanitizeZipPath(entry.name);
    if (!clean) {
      skippedFiles++;
      warnings.push(`Blocked unsafe archive path: ${entry.name}`);
      continue;
    }
    if (shouldSkipPath(clean)) {
      skippedFiles++;
      continue;
    }
    // Check declared uncompressed size if available in zip central directory
    const meta = (entry as unknown as { _data?: { uncompressedSize?: number } })._data;
    const isScaLock = SCA_LOCKFILES.has(clean.split("/").pop()?.toLowerCase() ?? "");
    const maxEntryBytes = isScaLock ? MAX_LOCKFILE_BYTES : MAX_FILE_BYTES;
    if (meta?.uncompressedSize && meta.uncompressedSize > maxEntryBytes) {
      skippedFiles++;
      warnings.push(`Skipped oversized file: ${clean}`);
      continue;
    }
    safePaths.push({ entry, path: clean });
  }

  const rootPrefix = stripCommonRoot(safePaths.map((s) => s.path));
  const files: ProjectFile[] = [];

  for (const { entry, path } of safePaths) {
    if (files.length >= MAX_FILES) {
      skippedFiles++;
      continue;
    }

    const isScaLock = SCA_LOCKFILES.has(path.split("/").pop()?.toLowerCase() ?? "");
    const maxEntryBytes = isScaLock ? MAX_LOCKFILE_BYTES : MAX_FILE_BYTES;

    const bytes = await entry.async("uint8array");
    totalUncompressedBytes += bytes.byteLength;
    if (totalUncompressedBytes > MAX_TOTAL_UNCOMPRESSED_BYTES) {
      throw new Error(
        `Archive uncompressed size exceeds the ${(MAX_TOTAL_UNCOMPRESSED_BYTES / (1024 * 1024)).toFixed(0)} MB zip-bomb safety limit.`
      );
    }

    if (bytes.byteLength > maxEntryBytes) {
      skippedFiles++;
      warnings.push(`Skipped oversized file: ${path}`);
      continue;
    }

    const content = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
    if (looksBinary(content)) {
      skippedFiles++;
      continue;
    }

    const displayPath = rootPrefix ? path.slice(rootPrefix.length) : path;
    const lines = content.split(/\r?\n/).length;
    files.push({
      path: displayPath,
      content,
      language: detectLanguage(displayPath),
      size: content.length,
      lines,
    });
  }

  if (files.length === 0) {
    throw new Error(
      "No readable source files were found in this archive (only ignored, binary, or oversized files)."
    );
  }

  if (safePaths.length > MAX_FILES) {
    warnings.push(
      `Scanned the first ${MAX_FILES} source files (skipped ${safePaths.length - MAX_FILES} extra files).`
    );
  }

  const projectName = projectNameRaw.replace(/\.zip$/i, "") || "uploaded-project";
  return {
    projectName,
    files: files.sort((a, b) => a.path.localeCompare(b.path)),
    skippedFiles,
    warnings,
  };
}

export async function extractProjectZip(file: File): Promise<ExtractedZipResult> {
  if (!file.name.toLowerCase().endsWith(".zip")) {
    throw new Error("Please upload a valid .zip archive.");
  }
  if (file.size > MAX_ZIP_BYTES) {
    throw new Error(
      `Archive exceeds the ${(MAX_ZIP_BYTES / (1024 * 1024)).toFixed(0)} MB limit.`
    );
  }
  const buffer = await file.arrayBuffer();
  return extractProjectZipBuffer(buffer, file.name);
}

export function computeLanguageStats(files: ProjectFile[]): LanguageStat[] {
  const map = new Map<string, LanguageStat>();
  for (const f of files) {
    const existing = map.get(f.language) ?? {
      language: f.language,
      files: 0,
      lines: 0,
    };
    existing.files += 1;
    existing.lines += f.lines;
    map.set(f.language, existing);
  }
  return Array.from(map.values()).sort((a, b) => b.lines - a.lines);
}

export async function buildPatchedZipBlob(
  projectName: string,
  files: ProjectFile[],
  auditReportMarkdown?: string
): Promise<Blob> {
  const zip = new JSZip();
  const folder = zip.folder(`${projectName}-patched`) ?? zip;

  for (const file of files) {
    folder.file(file.path, file.content);
  }
  if (auditReportMarkdown) {
    folder.file("CODEGUARD_AUDIT_REPORT.md", auditReportMarkdown);
  }

  return zip.generateAsync({ type: "blob" });
}
