import { z } from "zod";
import { NextResponse } from "next/server";
import type { AiProvider, Finding } from "@/types/audit";
import { askFollowUpQuestion } from "@/lib/ai-client";
import { redactSecretsInText } from "@/lib/redactor";

const AskSchema = z.object({
  question: z.string().min(2).max(1000),
  mode: z.enum(["qa", "test"]).optional(),
  provider: z.enum(["gemini", "ollama", "openai", "anthropic"]).optional(),
  model: z.string().max(80).optional(),
  ollamaUrl: z.string().max(200).optional(),
  fileContent: z.string().max(40_000).optional(),
  finding: z.object({
    id: z.string(),
    title: z.string(),
    category: z.enum(["security", "bug", "quality", "performance"]),
    severity: z.enum(["critical", "high", "medium", "low", "info"]),
    source: z.enum(["static", "gemini", "ai", "sca", "semgrep", "bandit"]),
    file: z.string(),
    lineStart: z.number(),
    lineEnd: z.number(),
    description: z.string(),
    attackerView: z.string(),
    impact: z.string(),
    fixSummary: z.string(),
    originalCode: z.string(),
    fixedCode: z.string(),
    status: z.enum(["open", "fixed", "dismissed"]),
  }),
});

export async function POST(req: Request) {
  try {
    const raw = await req.json();
    const parsed = AskSchema.safeParse(raw);
    if (!parsed.success) {
      return NextResponse.json(
        { error: "Invalid follow-up question payload." },
        { status: 400 }
      );
    }

    const provider: AiProvider = parsed.data.provider ?? "gemini";
    const headerKey =
      req.headers.get("x-ai-api-key")?.trim() ||
      req.headers.get("x-gemini-api-key")?.trim();
    const envKey =
      provider === "gemini"
        ? process.env.GEMINI_API_KEY?.trim()
        : provider === "openai"
          ? process.env.OPENAI_API_KEY?.trim()
          : provider === "anthropic"
            ? process.env.ANTHROPIC_API_KEY?.trim()
            : "";

    const apiKey =
      headerKey && headerKey.length > 8
        ? headerKey
        : envKey && envKey.length > 8 && envKey !== "your_gemini_api_key_here"
          ? envKey
          : "";

    if (provider !== "ollama" && !apiKey) {
      return NextResponse.json(
        {
          error:
            "Configure an AI API key (or switch to local Ollama) in Settings to ask follow-up questions.",
        },
        { status: 401 }
      );
    }

    const safeFinding: Finding = {
      ...parsed.data.finding,
      originalCode: redactSecretsInText(parsed.data.finding.originalCode).content,
    };

    const answer = await askFollowUpQuestion({
      finding: safeFinding,
      fileContent: redactSecretsInText(parsed.data.fileContent ?? "").content,
      question: parsed.data.question,
      mode: parsed.data.mode,
      provider,
      apiKey,
      model: parsed.data.model,
      ollamaUrl: parsed.data.ollamaUrl,
    });

    return NextResponse.json({ answer });
  } catch (err) {
    return NextResponse.json(
      {
        error:
          err instanceof Error ? err.message : "Failed to answer question.",
      },
      { status: 500 }
    );
  }
}
