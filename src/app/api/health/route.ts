import { NextResponse } from "next/server";
import { detectLocalScanners } from "@/lib/local-scanners";

export async function GET() {
  const hasServerKey = Boolean(
    process.env.GEMINI_API_KEY &&
      process.env.GEMINI_API_KEY.trim().length > 10 &&
      process.env.GEMINI_API_KEY !== "your_gemini_api_key_here"
  );

  const localScanners = await detectLocalScanners();

  return NextResponse.json({
    ok: true,
    hasServerGeminiKey: hasServerKey,
    defaultModel: "gemini-3.5-flash-lite",
    localScanners,
  });
}
