import { z } from "zod";
import { NextResponse } from "next/server";
import { extractProjectZipBuffer } from "@/lib/zip-handler";

const GithubSchema = z.object({
  url: z.string().min(10).max(300),
});

function parseGithubUrl(raw: string): { owner: string; repo: string; branch?: string } | null {
  try {
    const u = new URL(raw.trim());
    if (u.hostname !== "github.com" && u.hostname !== "www.github.com") {
      return null;
    }
    const parts = u.pathname.split("/").filter(Boolean);
    if (parts.length < 2) return null;
    const owner = parts[0];
    const repo = parts[1].replace(/\.git$/i, "");
    const branch = parts[2] === "tree" && parts[3] ? parts[3] : undefined;
    if (!/^[A-Za-z0-9_.-]+$/.test(owner) || !/^[A-Za-z0-9_.-]+$/.test(repo)) {
      return null;
    }
    return { owner, repo, branch };
  } catch {
    return null;
  }
}

export async function POST(req: Request) {
  try {
    const raw = await req.json();
    const parsed = GithubSchema.safeParse(raw);
    if (!parsed.success) {
      return NextResponse.json(
        { error: "Please provide a valid GitHub repository URL." },
        { status: 400 }
      );
    }

    const repoInfo = parseGithubUrl(parsed.data.url);
    if (!repoInfo) {
      return NextResponse.json(
        {
          error:
            "Enter a public GitHub URL like https://github.com/owner/repository",
        },
        { status: 400 }
      );
    }

    const ref = repoInfo.branch ?? "HEAD";
    const zipUrl = `https://api.github.com/repos/${repoInfo.owner}/${repoInfo.repo}/zipball/${encodeURIComponent(
      ref
    )}`;

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 25_000);
    const githubToken = req.headers.get("x-github-token")?.trim();

    try {
      const headers: Record<string, string> = {
        "User-Agent": "CodeGuard-AI",
        Accept: "application/vnd.github+json",
      };
      if (githubToken && githubToken.length > 10) {
        headers.Authorization = `Bearer ${githubToken}`;
      }

      const res = await fetch(zipUrl, {
        headers,
        signal: controller.signal,
      });

      if (!res.ok) {
        if (res.status === 404) {
          return NextResponse.json(
            {
              error:
                "Repository not found or is private. Add a GitHub Personal Access Token in Settings to scan private repos.",
            },
            { status: 404 }
          );
        }
        return NextResponse.json(
          { error: `GitHub returned HTTP ${res.status}.` },
          { status: 502 }
        );
      }

      const buffer = await res.arrayBuffer();
      const extracted = await extractProjectZipBuffer(
        buffer,
        `${repoInfo.owner}-${repoInfo.repo}`
      );
      return NextResponse.json(extracted);
    } finally {
      clearTimeout(timeout);
    }
  } catch (err) {
    return NextResponse.json(
      {
        error:
          err instanceof Error
            ? err.message
            : "Failed to import GitHub repository.",
      },
      { status: 500 }
    );
  }
}
