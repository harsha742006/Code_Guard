import type {
  AiProvider,
  Finding,
  FindingCategory,
  ProjectFile,
  Severity,
} from "@/types/audit";
import { redactFilesForAi } from "@/lib/redactor";
import { SCA_LOCKFILES } from "@/lib/zip-handler";

export interface AiAuditResult {
  summary: string;
  architectureNotes: string[];
  findings: Finding[];
  modelUsed: string;
  provider: AiProvider;
  redactedSecretsCount: number;
  chunksProcessed: number;
  filesCovered: number;
}

interface RawAiFinding {
  title?: string;
  category?: string;
  severity?: string;
  cwe?: string;
  owasp?: string;
  file?: string;
  lineStart?: number;
  lineEnd?: number;
  description?: string;
  attackerView?: string;
  impact?: string;
  fixSummary?: string;
  originalCode?: string;
  fixedCode?: string;
}

const VALID_SEVERITIES = new Set<Severity>([
  "critical",
  "high",
  "medium",
  "low",
  "info",
]);

const VALID_CATEGORIES = new Set<FindingCategory>([
  "security",
  "bug",
  "quality",
  "performance",
]);

const PRIORITY_PATTERNS = [
  /auth|login|session|token|jwt|oauth|perm|rbac|admin/i,
  /api|route|controller|handler|server|app\.(ts|js|py|go|java|rb|php)/i,
  /db|sql|query|repo|model|schema|prisma|mongo|postgres/i,
  /middleware|config|env|docker|yaml|yml|security|cors|crypto/i,
  /upload|file|exec|shell|fetch|proxy|webhook/i,
];

function scoreFilePriority(file: ProjectFile): number {
  let score = 0;
  for (let i = 0; i < PRIORITY_PATTERNS.length; i++) {
    if (PRIORITY_PATTERNS[i].test(file.path)) {
      score += (PRIORITY_PATTERNS.length - i) * 10;
    }
  }
  if (["Markdown", "Text", "CSS", "SCSS"].includes(file.language)) {
    score -= 20;
  }
  return score;
}

/**
 * Splits files into prioritized chunks so larger repositories can be audited across
 * multiple batches instead of silently dropping files after 28.
 */
function chunkFilesForAi(
  files: ProjectFile[],
  maxCharsPerChunk = 100_000,
  maxFilesPerChunk = 30,
  maxChunks = 20
): ProjectFile[][] {
  // Never waste AI tokens on SCA lockfiles
  const filtered = files.filter(
    (f) => !SCA_LOCKFILES.has(f.path.split("/").pop()?.toLowerCase() ?? "")
  );
  const sorted = [...filtered].sort((a, b) => {
    const diff = scoreFilePriority(b) - scoreFilePriority(a);
    if (diff !== 0) return diff;
    return a.size - b.size;
  });

  const chunks: ProjectFile[][] = [];
  let current: ProjectFile[] = [];
  let used = 0;

  for (const file of sorted) {
    if (chunks.length >= maxChunks) break;
    const annotatedSize = Math.min(file.content.length, 28_000) + file.lines * 5 + 80;
    if (
      current.length > 0 &&
      (current.length >= maxFilesPerChunk || used + annotatedSize > maxCharsPerChunk)
    ) {
      chunks.push(current);
      current = [];
      used = 0;
      if (chunks.length >= maxChunks) break;
    }
    current.push(file);
    used += annotatedSize;
  }

  if (current.length > 0 && chunks.length < maxChunks) {
    chunks.push(current);
  }

  return chunks;
}

function formatFilesPrompt(files: ProjectFile[]): string {
  return files
    .map((file) => {
      const numbered = file.content
        .split(/\r?\n/)
        .slice(0, 2000)
        .map((line, idx) => `${idx + 1}| ${line}`)
        .join("\n");
      return `=== FILE: ${file.path} (${file.language}, ${file.lines} lines) ===\n${numbered}`;
    })
    .join("\n\n");
}

function extractJsonObject(text: string): Record<string, unknown> {
  const trimmed = text.trim();
  const fenced = trimmed.match(/```(?:json)?\s*([\s\S]*?)```/i);
  const candidate = fenced ? fenced[1].trim() : trimmed;
  try {
    return JSON.parse(candidate) as Record<string, unknown>;
  } catch {
    const firstBrace = candidate.indexOf("{");
    const lastBrace = candidate.lastIndexOf("}");
    if (firstBrace !== -1 && lastBrace > firstBrace) {
      return JSON.parse(candidate.slice(firstBrace, lastBrace + 1)) as Record<
        string,
        unknown
      >;
    }
    throw new Error("AI provider returned non-JSON output.");
  }
}

async function fetchWithRetry(
  url: string,
  init: RequestInit,
  retries = 2
): Promise<Response> {
  let attempt = 0;
  while (true) {
    const res = await fetch(url, init);
    if (
      attempt < retries &&
      (res.status === 429 ||
        res.status === 502 ||
        res.status === 503 ||
        res.status === 504)
    ) {
      attempt++;
      await new Promise((r) => setTimeout(r, 1200 * attempt));
      continue;
    }
    return res;
  }
}

async function callProviderJson(params: {
  provider: AiProvider;
  model: string;
  apiKey: string;
  ollamaUrl?: string;
  systemPrompt: string;
  userPrompt: string;
  jsonMode?: boolean;
}): Promise<string> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 55_000);

  try {
    if (params.provider === "gemini") {
      const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(
        params.model
      )}:generateContent?key=${encodeURIComponent(params.apiKey)}`;
      const res = await fetchWithRetry(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        signal: controller.signal,
        body: JSON.stringify({
          systemInstruction: { parts: [{ text: params.systemPrompt }] },
          contents: [{ role: "user", parts: [{ text: params.userPrompt }] }],
          generationConfig: {
            temperature: 0.2,
            ...(params.jsonMode ? { responseMimeType: "application/json" } : {}),
            maxOutputTokens: 8192,
          },
        }),
      });
      if (!res.ok) {
        const errText = await res.text().catch(() => "");
        if (res.status === 400 || res.status === 403) {
          throw new Error("Gemini API rejected the key or request.");
        }
        if (res.status === 429) {
          throw new Error("Gemini API rate limit reached.");
        }
        throw new Error(`Gemini HTTP ${res.status}: ${errText.slice(0, 120)}`);
      }
      const payload = (await res.json()) as {
        candidates?: { content?: { parts?: { text?: string }[] } }[];
      };
      return (
        payload.candidates?.[0]?.content?.parts
          ?.map((p) => p.text ?? "")
          .join("") ?? ""
      );
    }

    if (params.provider === "openai") {
      const res = await fetchWithRetry("https://api.openai.com/v1/chat/completions", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${params.apiKey}`,
        },
        signal: controller.signal,
        body: JSON.stringify({
          model: params.model,
          temperature: 0.2,
          ...(params.jsonMode ? { response_format: { type: "json_object" } } : {}),
          messages: [
            { role: "system", content: params.systemPrompt },
            { role: "user", content: params.userPrompt },
          ],
        }),
      });
      if (!res.ok) {
        const errText = await res.text().catch(() => "");
        throw new Error(`OpenAI HTTP ${res.status}: ${errText.slice(0, 120)}`);
      }
      const payload = (await res.json()) as {
        choices?: { message?: { content?: string } }[];
      };
      return payload.choices?.[0]?.message?.content ?? "";
    }

    if (params.provider === "anthropic") {
      const res = await fetchWithRetry("https://api.anthropic.com/v1/messages", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-api-key": params.apiKey,
          "anthropic-version": "2023-06-01",
        },
        signal: controller.signal,
        body: JSON.stringify({
          model: params.model,
          max_tokens: 4096,
          temperature: 0.2,
          system: params.systemPrompt,
          messages: [{ role: "user", content: params.userPrompt }],
        }),
      });
      if (!res.ok) {
        const errText = await res.text().catch(() => "");
        throw new Error(`Anthropic HTTP ${res.status}: ${errText.slice(0, 120)}`);
      }
      const payload = (await res.json()) as {
        content?: { type?: string; text?: string }[];
      };
      return (
        payload.content
          ?.filter((b) => b.type === "text")
          .map((b) => b.text ?? "")
          .join("") ?? ""
      );
    }

    // Ollama local endpoint
    const base = (params.ollamaUrl || "http://localhost:11434").replace(/\/+$/, "");
    const res = await fetch(`${base}/api/chat`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      signal: controller.signal,
      body: JSON.stringify({
        model: params.model,
        stream: false,
        ...(params.jsonMode ? { format: "json" } : {}),
        messages: [
          { role: "system", content: params.systemPrompt },
          { role: "user", content: params.userPrompt },
        ],
      }),
    });
    if (!res.ok) {
      const errText = await res.text().catch(() => "");
      throw new Error(`Ollama HTTP ${res.status}: ${errText.slice(0, 120)}`);
    }
    const payload = (await res.json()) as { message?: { content?: string } };
    return payload.message?.content ?? "";
  } finally {
    clearTimeout(timeout);
  }
}

export async function runAiAudit(params: {
  projectName: string;
  files: ProjectFile[];
  staticFindings: Finding[];
  provider: AiProvider;
  apiKey: string;
  model?: string;
  ollamaUrl?: string;
  codingGuidelines?: string;
  onChunkProgress?: (chunkIdx: number, totalChunks: number) => void;
  onChunkComplete?: (chunkIdx: number, totalChunks: number, findingsCount: number) => void;
}): Promise<AiAuditResult> {
  const defaultModels: Record<AiProvider, string> = {
    gemini: "gemini-3.5-flash-lite",
    openai: "gpt-4o-mini",
    anthropic: "claude-3-5-sonnet-latest",
    ollama: "qwen2.5-coder:7b",
  };
  const requestedModel = params.model?.trim() || defaultModels[params.provider];
  const modelUsed =
    requestedModel === "gemini-2.5-flash"
      ? "gemini-3.5-flash-lite"
      : requestedModel === "gemini-2.5-pro"
        ? "gemini-3.1-pro-preview"
        : requestedModel;

  // Redact secrets before sending code to external AI providers (skip redaction only for local Ollama if desired, or redact everywhere for safety)
  const { files: safeFiles, redactedCount } =
    params.provider === "ollama"
      ? { files: params.files, redactedCount: 0 }
      : redactFilesForAi(params.files);

  const chunks = chunkFilesForAi(safeFiles);
  const validPaths = new Set(params.files.map((f) => f.path));

  const guidelinesBlock = params.codingGuidelines?.trim()
    ? `\nTeam coding & security guidelines to enforce:\n${params.codingGuidelines.trim()}\n`
    : "";

  const systemPrompt = `You are CodeGuard, a senior principal engineer and defensive application security auditor (like CodeRabbit + Snyk combined).
Analyze the uploaded source code files for:
1. Real coding bugs, logic flaws, race conditions, null/async errors, and broken edge cases.
2. Defensive security vulnerabilities (OWASP Top 10 / CWE) from a threat-modeling perspective — explain conceptually how a weakness could be abused, WITHOUT writing weaponized exploit scripts, attack payloads, or live-target attack instructions.
3. High-impact code quality and performance improvements.${guidelinesBlock}

Strict rules:
- Output ONLY valid JSON matching the schema below.
- Only cite files and line numbers that actually exist in the provided snippet.
- Provide accurate, drop-in \`originalCode\` (exact snippet from the file without line-number prefixes) and \`fixedCode\` (safe, clean, working replacement code).
- Prioritize real, concrete findings over nitpicks. Return up to 12 highest-value findings per batch.

JSON schema:
{
  "summary": "2-3 sentence executive summary of this batch's bugs and security posture.",
  "architectureNotes": ["2-4 short, actionable observations about architecture, auth/data flow, or missing guardrails."],
  "findings": [
    {
      "title": "Concise issue title",
      "category": "security | bug | quality | performance",
      "severity": "critical | high | medium | low | info",
      "cwe": "CWE-XXX (if applicable)",
      "owasp": "A0X:2021 ... (if applicable)",
      "file": "exact/path/from/input",
      "lineStart": 10,
      "lineEnd": 18,
      "description": "Clear technical explanation of what is wrong.",
      "attackerView": "Defensive threat-modeling explanation of how this weakness could be misused conceptually (no exploit payloads).",
      "impact": "Concrete business or technical impact.",
      "fixSummary": "Short summary of how to fix it properly.",
      "originalCode": "Exact lines from the file (NO line number prefix)",
      "fixedCode": "Corrected drop-in replacement code"
    }
  ]
}`;

  const allFindings: Finding[] = [];
  const summaries: string[] = [];
  const noteSet = new Set<string>();
  let counter = 1;

  for (let idx = 0; idx < chunks.length; idx++) {
    params.onChunkProgress?.(idx + 1, chunks.length);
    const chunk = chunks[idx];
    const chunkPaths = new Set(chunk.map((c) => c.path));
    const staticSummary = params.staticFindings
      .filter((f) => chunkPaths.has(f.file))
      .slice(0, 20)
      .map(
        (f) =>
          `- [${f.severity.toUpperCase()}] ${f.file}:${f.lineStart} ${f.title} (${f.cwe ?? f.ruleId})`
      )
      .join("\n");

    const userPrompt = `Project name: ${params.projectName} (Batch ${idx + 1} of ${chunks.length}, ${chunk.length} files).

Already flagged by Layer 1 static rules (focus on deeper logic bugs, auth/authorization gaps, data flow vulnerabilities, race conditions, and better multi-line fixes):
${staticSummary || "(none)"}

Source files:
${formatFilesPrompt(chunk)}`;

    const rawText = await callProviderJson({
      provider: params.provider,
      model: modelUsed,
      apiKey: params.apiKey,
      ollamaUrl: params.ollamaUrl,
      systemPrompt,
      userPrompt,
      jsonMode: true,
    });

    if (!rawText) continue;

    const parsed = extractJsonObject(rawText);
    if (parsed.summary) summaries.push(String(parsed.summary));
    if (Array.isArray(parsed.architectureNotes)) {
      for (const n of parsed.architectureNotes) {
        noteSet.add(String(n));
      }
    }

    const rawFindings = Array.isArray(parsed.findings)
      ? (parsed.findings as RawAiFinding[])
      : [];

    for (const item of rawFindings) {
      if (!item.title || !item.file || !validPaths.has(item.file)) continue;
      const sev = VALID_SEVERITIES.has(item.severity as Severity)
        ? (item.severity as Severity)
        : "medium";
      const cat = VALID_CATEGORIES.has(item.category as FindingCategory)
        ? (item.category as FindingCategory)
        : "bug";
      const lineStart = Math.max(1, Number(item.lineStart) || 1);
      const lineEnd = Math.max(lineStart, Number(item.lineEnd) || lineStart);

      allFindings.push({
        id: `ai-${counter++}`,
        title: String(item.title),
        category: cat,
        severity: sev,
        source: params.provider === "gemini" ? "gemini" : "ai",
        cwe: item.cwe ? String(item.cwe) : undefined,
        owasp: item.owasp ? String(item.owasp) : undefined,
        file: item.file,
        lineStart,
        lineEnd,
        description: String(item.description ?? ""),
        attackerView: String(
          item.attackerView ??
            "Improper handling here may allow unintended behavior or weakened defensive boundaries."
        ),
        impact: String(item.impact ?? "Potential reliability or security regression."),
        fixSummary: String(item.fixSummary ?? "Apply the suggested corrected code."),
        originalCode: String(item.originalCode ?? ""),
        fixedCode: String(item.fixedCode ?? ""),
        status: "open",
      });
    }

    params.onChunkComplete?.(idx + 1, chunks.length, allFindings.length);
  }

  return {
    summary:
      summaries[0] ??
      `Completed AI deep review across ${chunks.length} batch(es).`,
    architectureNotes: Array.from(noteSet).slice(0, 6),
    findings: allFindings,
    modelUsed,
    provider: params.provider,
    redactedSecretsCount: redactedCount,
    chunksProcessed: chunks.length,
    filesCovered: chunks.reduce((acc, c) => acc + c.length, 0),
  };
}

export async function askFollowUpQuestion(params: {
  finding: Finding;
  fileContent: string;
  question: string;
  mode?: "qa" | "test";
  provider: AiProvider;
  apiKey: string;
  model?: string;
  ollamaUrl?: string;
}): Promise<string> {
  const defaultModels: Record<AiProvider, string> = {
    gemini: "gemini-3.5-flash-lite",
    openai: "gpt-4o-mini",
    anthropic: "claude-3-5-sonnet-latest",
    ollama: "qwen2.5-coder:7b",
  };
  const requestedModel = params.model?.trim() || defaultModels[params.provider];
  const modelUsed =
    requestedModel === "gemini-2.5-flash"
      ? "gemini-3.5-flash-lite"
      : requestedModel === "gemini-2.5-pro"
        ? "gemini-3.1-pro-preview"
        : requestedModel;

  const isTestGen = params.mode === "test";
  const systemPrompt = isTestGen
    ? "You are CodeGuard, a senior test engineer. Write a clean, concise defensive regression unit test (Vitest/Jest for JS/TS, pytest for Python, or standard test framework for the file's language) verifying the suggested fix works and unsafe inputs are safely rejected. Output only the test code with brief inline comments. Never write exploit payloads."
    : "You are CodeGuard, a senior security & software engineer. Answer the developer's follow-up question concisely and defensively. Never generate exploit payloads or attack instructions.";

  const userPrompt = `Finding: [${params.finding.severity.toUpperCase()}] ${params.finding.title}
File: ${params.finding.file}:${params.finding.lineStart}-${params.finding.lineEnd}
Description: ${params.finding.description}

Original Snippet:
\`\`\`
${params.finding.originalCode}
\`\`\`

Current Suggested Fix:
\`\`\`
${params.finding.fixedCode}
\`\`\`

${isTestGen ? "Task: Write a focused regression unit test for this fix." : `Developer's Question: ${params.question}`}`;

  return callProviderJson({
    provider: params.provider,
    model: modelUsed,
    apiKey: params.apiKey,
    ollamaUrl: params.ollamaUrl,
    systemPrompt,
    userPrompt,
    jsonMode: false,
  });
}

export function mergeFindings(
  staticFindings: Finding[],
  aiFindings: Finding[]
): Finding[] {
  const merged = [...aiFindings];

  for (const st of staticFindings) {
    const overlaps = aiFindings.some(
      (ai) =>
        ai.file === st.file &&
        Math.abs(ai.lineStart - st.lineStart) <= 3 &&
        (ai.cwe === st.cwe || ai.category === st.category)
    );
    if (!overlaps) {
      merged.push(st);
    }
  }

  return merged;
}
