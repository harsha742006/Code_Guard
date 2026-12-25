import { z } from "zod";
import { NextResponse } from "next/server";
import type { AiProvider, AuditReport, StreamEvent } from "@/types/audit";
import { computeLanguageStats, SCA_LOCKFILES } from "@/lib/zip-handler";
import { runStaticScan } from "@/lib/static-scanner";
import { runScaScan } from "@/lib/sca-scanner";
import { runLocalScanners } from "@/lib/local-scanners";
import { mergeFindings, runAiAudit } from "@/lib/ai-client";
import { redactFilesForAi } from "@/lib/redactor";
import {
  calculateScores,
  countBySeverity,
  sortFindings,
} from "@/lib/scoring";

const FileSchema = z.object({
  path: z.string().min(1).max(500),
  content: z.string().max(5_300_000),
  language: z.string().max(50).optional(),
  size: z.number().optional(),
  lines: z.number().optional(),
});

const CustomRuleSchema = z.object({
  id: z.string().max(40),
  title: z.string().min(2).max(120),
  pattern: z.string().min(2).max(200),
  severity: z.enum(["critical", "high", "medium", "low", "info"]),
  fixSummary: z.string().max(300),
});

const AnalyzeSchema = z.object({
  projectName: z.string().min(1).max(100),
  files: z.array(FileSchema).min(1).max(1050),
  skippedFiles: z.number().optional(),
  warnings: z.array(z.string()).max(60).optional(),
  provider: z.enum(["gemini", "ollama", "openai", "anthropic"]).optional(),
  model: z.string().max(80).optional(),
  ollamaUrl: z.string().max(200).optional(),
  enableAi: z.boolean().optional(),
  enableSca: z.boolean().optional(),
  enableLocalScanners: z.boolean().optional(),
  codingGuidelines: z.string().max(2000).optional(),
  customRules: z.array(CustomRuleSchema).max(30).optional(),
});

function resolveApiKey(provider: AiProvider, req: Request): string {
  const headerKey =
    req.headers.get("x-ai-api-key")?.trim() ||
    req.headers.get("x-gemini-api-key")?.trim();
  if (headerKey && headerKey.length > 8) return headerKey;

  if (provider === "gemini") {
    const k = process.env.GEMINI_API_KEY?.trim();
    if (k && k.length > 10 && k !== "your_gemini_api_key_here") return k;
  } else if (provider === "openai") {
    return process.env.OPENAI_API_KEY?.trim() ?? "";
  } else if (provider === "anthropic") {
    return process.env.ANTHROPIC_API_KEY?.trim() ?? "";
  }
  return "";
}

export async function POST(req: Request) {
  const startedAt = Date.now();
  const wantsStream = req.headers.get("accept")?.includes("application/x-ndjson");

  let parsedBody: z.infer<typeof AnalyzeSchema>;
  try {
    const raw = await req.json();
    const checked = AnalyzeSchema.safeParse(raw);
    if (!checked.success) {
      return NextResponse.json(
        {
          error:
            checked.error.issues[0]?.message ||
            "Invalid analysis request payload.",
        },
        { status: 400 }
      );
    }
    parsedBody = checked.data;
  } catch {
    return NextResponse.json(
      { error: "Invalid JSON request body." },
      { status: 400 }
    );
  }

  const projectName = parsedBody.projectName;
  const files = parsedBody.files.map((f) => ({
    path: f.path,
    content: f.content,
    language: f.language || "Text",
    size: f.size ?? f.content.length,
    lines: f.lines ?? f.content.split(/\r?\n/).length,
  }));

  const provider: AiProvider = parsedBody.provider ?? "gemini";
  const apiKey = resolveApiKey(provider, req);
  const enableAi = parsedBody.enableAi !== false;
  const enableSca = parsedBody.enableSca !== false;
  const enableLocalScanners = parsedBody.enableLocalScanners !== false;
  const canRunAi =
    enableAi && (provider === "ollama" || apiKey.length > 8);

  const executeAudit = async (emit?: (ev: StreamEvent) => void): Promise<AuditReport> => {
    const sourceFiles = files.filter(
      (f) => !SCA_LOCKFILES.has(f.path.split("/").pop()?.toLowerCase() ?? "")
    );
    const totalLines = sourceFiles.reduce((acc, f) => acc + f.lines, 0);
    const languages = computeLanguageStats(sourceFiles);

    emit?.({ type: "progress", step: 2, message: "Running static security & bug rules..." });
    const staticFindings = runStaticScan(files, parsedBody.customRules ?? []);
    const redactionPreview = redactFilesForAi(sourceFiles);
    emit?.({
      type: "static_complete",
      findings: sortFindings(staticFindings),
      redactedSecretsCount: redactionPreview.redactedCount,
    });

    let localFindings: AuditReport["findings"] = [];
    let localScannersUsed: string[] = [];
    if (enableLocalScanners) {
      emit?.({
        type: "progress",
        step: 2,
        message: "Checking local AST analyzers (Semgrep / Bandit)...",
      });
      const localRes = await runLocalScanners(sourceFiles);
      localFindings = localRes.findings;
      localScannersUsed = localRes.used;
    }

    let scaFindings: AuditReport["findings"] = [];
    let scaPackagesChecked = 0;
    if (enableSca) {
      emit?.({
        type: "progress",
        step: 2,
        message: "Checking direct & transitive dependencies against OSV.dev...",
      });
      const sca = await runScaScan(files);
      scaFindings = sca.findings;
      scaPackagesChecked = sca.packagesChecked;
      emit?.({
        type: "sca_complete",
        findings: scaFindings,
        packagesChecked: scaPackagesChecked,
      });
    }

    let mode: AuditReport["mode"] = "static-only";
    let modelUsed: string | undefined;
    let aiNotice: string | undefined;
    let summary = "";
    let architectureNotes: string[] = [];
    let redactedSecretsCount = redactionPreview.redactedCount;
    let aiFilesCovered: number | undefined;
    const baseFindings = [...staticFindings, ...localFindings, ...scaFindings];
    let mergedFindings = baseFindings;

    if (canRunAi) {
      try {
        const ai = await runAiAudit({
          projectName,
          files: sourceFiles,
          staticFindings: [...staticFindings, ...localFindings],
          provider,
          apiKey,
          model: parsedBody.model,
          ollamaUrl: parsedBody.ollamaUrl,
          codingGuidelines: parsedBody.codingGuidelines,
          onChunkProgress: (idx, total) => {
            emit?.({
              type: "progress",
              step: 3,
              message: `Running ${provider} deep review (batch ${idx}/${total})...`,
            });
          },
          onChunkComplete: (chunkIndex, totalChunks, findingsCount) => {
            emit?.({
              type: "ai_chunk_complete",
              chunkIndex,
              totalChunks,
              findingsCount,
            });
          },
        });
        mode = provider === "gemini" ? "static+gemini" : "static+ai";
        modelUsed = ai.modelUsed;
        summary = ai.summary;
        architectureNotes = ai.architectureNotes;
        redactedSecretsCount = ai.redactedSecretsCount;
        aiFilesCovered = ai.filesCovered;
        mergedFindings = mergeFindings(baseFindings, ai.findings);
      } catch (err) {
        const message =
          err instanceof Error ? err.message : "AI analysis failed.";
        aiNotice = `AI deep audit skipped: ${message} Showing Layer 1 static + dependency scan results.`;
      }
    } else if (enableAi) {
      aiNotice =
        "Running in Static Rules Only mode. Add an API key (Gemini/OpenAI/Anthropic) or switch to local Ollama in Settings for deep AI review.";
    }

    emit?.({ type: "progress", step: 4, message: "Scoring risk posture..." });
    const sorted = sortFindings(mergedFindings);
    const counts = countBySeverity(sorted);
    const scores = calculateScores(sorted);

    if (!summary) {
      summary =
        sorted.length === 0
          ? `Static scanning inspected ${files.length} files (${totalLines.toLocaleString()} lines) and found no high-confidence rule matches.`
          : `Inspected ${files.length} files (${totalLines.toLocaleString()} lines) and identified ${counts.critical} critical, ${counts.high} high, ${counts.medium} medium, and ${counts.low} low findings.`;
    }

    if (architectureNotes.length === 0) {
      const topLangs = languages
        .slice(0, 3)
        .map((l) => l.language)
        .join(", ");
      architectureNotes = [
        `Primary languages detected: ${topLangs || "Mixed"}.`,
        redactedSecretsCount > 0
          ? `${redactedSecretsCount} secret literal(s) were automatically redacted before outbound AI calls.`
          : `Uploaded archives are extracted in memory — source files are never written to disk.`,
        scaPackagesChecked > 0
          ? `Checked ${scaPackagesChecked} declared package(s) against the OSV.dev advisory database.`
          : `Run npm audit / pip-audit alongside source review to catch transitive dependency CVEs.`,
      ];
    }

    return {
      id: `audit-${Date.now().toString(36)}`,
      projectName,
      timestamp: new Date().toISOString(),
      durationMs: Date.now() - startedAt,
      mode,
      provider: canRunAi ? provider : undefined,
      modelUsed,
      aiNotice,
      redactedSecretsCount,
      scaPackagesChecked,
      localScannersUsed,
      aiFilesCovered,
      warnings: parsedBody.warnings,
      summary,
      architectureNotes,
      filesScanned: sourceFiles.length,
      totalLines,
      skippedFiles: parsedBody.skippedFiles ?? 0,
      languages,
      scores,
      counts,
      findings: sorted,
    };
  };

  if (!wantsStream) {
    try {
      const report = await executeAudit();
      return NextResponse.json(report);
    } catch (err) {
      return NextResponse.json(
        {
          error:
            err instanceof Error ? err.message : "Unexpected analysis error.",
        },
        { status: 500 }
      );
    }
  }

  const encoder = new TextEncoder();
  const stream = new ReadableStream({
    async start(controller) {
      const emit = (ev: StreamEvent) => {
        try {
          controller.enqueue(encoder.encode(JSON.stringify(ev) + "\n"));
        } catch {
          // Stream closed by client
        }
      };
      try {
        const report = await executeAudit(emit);
        emit({ type: "complete", report });
      } catch (err) {
        emit({
          type: "error",
          error:
            err instanceof Error ? err.message : "Unexpected analysis error.",
        });
      } finally {
        try {
          controller.close();
        } catch {
          // Already closed
        }
      }
    },
  });

  return new Response(stream, {
    headers: {
      "Content-Type": "application/x-ndjson; charset=utf-8",
      "Cache-Control": "no-cache",
    },
  });
}
