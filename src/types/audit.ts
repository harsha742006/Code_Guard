export type Severity = "critical" | "high" | "medium" | "low" | "info";

export type FindingCategory = "security" | "bug" | "quality" | "performance";

export type FindingStatus = "open" | "fixed" | "dismissed";

export type FindingSource = "static" | "gemini" | "ai" | "sca" | "semgrep" | "bandit";

export type AiProvider = "gemini" | "ollama" | "openai" | "anthropic";

export interface ProjectFile {
  path: string;
  content: string;
  language: string;
  size: number;
  lines: number;
}

export interface Finding {
  id: string;
  title: string;
  category: FindingCategory;
  severity: Severity;
  source: FindingSource;
  ruleId?: string;
  cwe?: string;
  owasp?: string;
  file: string;
  lineStart: number;
  lineEnd: number;
  description: string;
  attackerView: string;
  impact: string;
  fixSummary: string;
  originalCode: string;
  fixedCode: string;
  status: FindingStatus;
  /** Snapshot of the file's content before this finding's patch was applied (for Undo) */
  prePatchFileContent?: string;
}

export interface LanguageStat {
  language: string;
  files: number;
  lines: number;
}

export interface AuditScores {
  overall: number;
  security: number;
  quality: number;
  grade: "A+" | "A" | "B" | "C" | "D" | "F";
}

export interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

export interface AuditReport {
  id: string;
  projectName: string;
  timestamp: string;
  durationMs: number;
  mode: "static+ai" | "static+gemini" | "static-only";
  provider?: AiProvider;
  modelUsed?: string;
  aiNotice?: string;
  redactedSecretsCount?: number;
  scaPackagesChecked?: number;
  localScannersUsed?: string[];
  aiFilesCovered?: number;
  warnings?: string[];
  summary: string;
  architectureNotes: string[];
  filesScanned: number;
  totalLines: number;
  skippedFiles: number;
  languages: LanguageStat[];
  scores: AuditScores;
  counts: SeverityCounts;
  findings: Finding[];
}

export interface AnalyzeRequest {
  projectName: string;
  files: ProjectFile[];
  skippedFiles?: number;
  warnings?: string[];
  provider?: AiProvider;
  model?: string;
  ollamaUrl?: string;
  enableAi?: boolean;
  enableSca?: boolean;
  enableLocalScanners?: boolean;
  codingGuidelines?: string;
  customRules?: CustomRule[];
}

export interface SavedReportMeta {
  id: string;
  projectName: string;
  timestamp: string;
  mode: AuditReport["mode"];
  modelUsed?: string;
  scores: AuditScores;
  counts: SeverityCounts;
  filesScanned: number;
  totalFindings: number;
  report: AuditReport;
  files?: ProjectFile[];
}

export interface CustomRule {
  id: string;
  title: string;
  pattern: string;
  severity: Severity;
  fixSummary: string;
}

export interface UserSettings {
  provider: AiProvider;
  apiKey: string;
  model: string;
  ollamaUrl: string;
  githubToken: string;
  useAiWhenAvailable: boolean;
  enableSca: boolean;
  enableLocalScanners: boolean;
  theme: "dark" | "light";
  codingGuidelines: string;
  customRules: CustomRule[];
}

export type StreamEvent =
  | {
      type: "progress";
      step: number;
      message: string;
    }
  | {
      type: "static_complete";
      findings: Finding[];
      redactedSecretsCount: number;
    }
  | {
      type: "sca_complete";
      findings: Finding[];
      packagesChecked: number;
    }
  | {
      type: "ai_chunk_complete";
      chunkIndex: number;
      totalChunks: number;
      findingsCount: number;
    }
  | {
      type: "complete";
      report: AuditReport;
    }
  | {
      type: "error";
      error: string;
    };
