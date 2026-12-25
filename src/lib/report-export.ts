import type { AuditReport } from "@/types/audit";

export function generateMarkdownReport(report: AuditReport): string {
  const lines: string[] = [];
  lines.push(`# CodeGuard AI Audit Report — ${report.projectName}`);
  lines.push("");
  lines.push(`- **Generated:** ${new Date(report.timestamp).toLocaleString()}`);
  lines.push(
    `- **Engine:** ${
      report.mode === "static+gemini"
        ? `Static Rules + Gemini (${report.modelUsed ?? "gemini-3.5-flash-lite"})`
        : "Static Rules Only"
    }`
  );
  lines.push(
    `- **Files Scanned:** ${report.filesScanned} (${report.totalLines.toLocaleString()} lines)`
  );
  lines.push(
    `- **Scores:** Overall **${report.scores.overall}/100 (${report.scores.grade})** | Security **${report.scores.security}/100** | Quality **${report.scores.quality}/100**`
  );
  lines.push(
    `- **Findings:** Critical: ${report.counts.critical} · High: ${report.counts.high} · Medium: ${report.counts.medium} · Low: ${report.counts.low} · Info: ${report.counts.info}`
  );
  lines.push("");
  lines.push("## Executive Summary");
  lines.push("");
  lines.push(report.summary);
  lines.push("");

  if (report.architectureNotes.length > 0) {
    lines.push("## Architecture & Hardening Notes");
    lines.push("");
    for (const note of report.architectureNotes) {
      lines.push(`- ${note}`);
    }
    lines.push("");
  }

  lines.push("## Detailed Findings & Suggested Fixes");
  lines.push("");

  for (const f of report.findings) {
    if (f.status === "dismissed") continue;
    lines.push(
      `### [${f.severity.toUpperCase()}] ${f.title} (${f.status.toUpperCase()})`
    );
    lines.push(
      `- **Location:** \`${f.file}:${f.lineStart}-${f.lineEnd}\` | **Category:** ${f.category} | **Source:** ${f.source}`
    );
    if (f.cwe || f.owasp) {
      lines.push(
        `- **Standards:** ${[f.cwe, f.owasp].filter(Boolean).join(" · ")}`
      );
    }
    lines.push("");
    lines.push(`**Issue:** ${f.description}`);
    lines.push("");
    lines.push(`**Attacker Mindset (Defensive Risk):** ${f.attackerView}`);
    lines.push("");
    lines.push(`**Impact:** ${f.impact}`);
    lines.push("");
    lines.push(`**How to Fix:** ${f.fixSummary}`);
    if (f.originalCode) {
      lines.push("");
      lines.push("**Before:**");
      lines.push("```");
      lines.push(f.originalCode);
      lines.push("```");
    }
    if (f.fixedCode) {
      lines.push("");
      lines.push("**After (Recommended Fix):**");
      lines.push("```");
      lines.push(f.fixedCode);
      lines.push("```");
    }
    lines.push("");
    lines.push("---");
    lines.push("");
  }

  return lines.join("\n");
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export function generateHtmlReport(report: AuditReport): string {
  const sevColor: Record<string, string> = {
    critical: "#fb7185",
    high: "#fb923c",
    medium: "#fbbf24",
    low: "#38bdf8",
    info: "#94a3b8",
  };

  const findingBlocks = report.findings
    .filter((f) => f.status !== "dismissed")
    .map(
      (f) => `
      <section class="card">
        <div class="card-head">
          <span class="badge" style="color:${sevColor[f.severity]};border-color:${sevColor[f.severity]}44;background:${sevColor[f.severity]}18">${escapeHtml(f.severity.toUpperCase())}</span>
          <h3>${escapeHtml(f.title)}</h3>
          <span class="meta">${escapeHtml(f.file)}:${f.lineStart}-${f.lineEnd}</span>
        </div>
        <p class="tags">${escapeHtml([f.category, f.cwe, f.owasp, f.status].filter(Boolean).join(" · "))}</p>
        <p><strong>Issue:</strong> ${escapeHtml(f.description)}</p>
        <p><strong>Attacker Perspective (Defensive):</strong> ${escapeHtml(f.attackerView)}</p>
        <p><strong>Impact:</strong> ${escapeHtml(f.impact)}</p>
        <p><strong>Fix:</strong> ${escapeHtml(f.fixSummary)}</p>
        <div class="diff">
          <div><div class="code-label bad">Before</div><pre>${escapeHtml(f.originalCode)}</pre></div>
          <div><div class="code-label good">After</div><pre>${escapeHtml(f.fixedCode)}</pre></div>
        </div>
      </section>`
    )
    .join("\n");

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>CodeGuard AI Report — ${escapeHtml(report.projectName)}</title>
<style>
  body { font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background:#090b0f; color:#e2e8f0; margin:0; padding:32px 20px; line-height:1.55; }
  main { max-width:1040px; margin:0 auto; }
  h1 { margin:0 0 8px; font-size:24px; }
  .sub { color:#94a3b8; font-size:13px; margin-bottom:24px; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; margin-bottom:24px; }
  .kpi { background:#11151d; border:1px solid #1f2633; border-radius:10px; padding:14px; }
  .kpi small { color:#94a3b8; display:block; font-size:12px; }
  .kpi strong { font-size:22px; }
  .card { background:#11151d; border:1px solid #1f2633; border-radius:10px; padding:18px; margin-bottom:16px; }
  .card-head { display:flex; flex-wrap:wrap; align-items:center; gap:10px; }
  .card-head h3 { margin:0; font-size:16px; flex:1; }
  .meta { font-family:ui-monospace,SFMono-Regular,Consolas,monospace; font-size:12px; color:#94a3b8; }
  .tags { font-size:12px; color:#94a3b8; margin:6px 0 12px; }
  .badge { font-size:11px; font-weight:700; border:1px solid; padding:2px 8px; border-radius:999px; }
  .diff { display:grid; grid-template-columns:1fr 1fr; gap:12px; margin-top:12px; }
  @media (max-width:720px){ .diff { grid-template-columns:1fr; } }
  .code-label { font-size:11px; font-weight:600; text-transform:uppercase; padding:4px 8px; border-radius:6px 6px 0 0; }
  .bad { background:#3f161f; color:#fda4af; }
  .good { background:#0f2e24; color:#6ee7b7; }
  pre { margin:0; padding:12px; background:#0b0e14; border:1px solid #1f2633; border-radius:0 0 6px 6px; overflow:auto; font-size:12px; }
</style>
</head>
<body>
<main>
  <h1>CodeGuard AI Audit Report — ${escapeHtml(report.projectName)}</h1>
  <div class="sub">Generated ${escapeHtml(new Date(report.timestamp).toLocaleString())} · ${report.filesScanned} files · ${report.totalLines.toLocaleString()} lines · Engine: ${escapeHtml(report.mode)}</div>
  <div class="grid">
    <div class="kpi"><small>Overall Grade</small><strong>${report.scores.grade} (${report.scores.overall})</strong></div>
    <div class="kpi"><small>Security Score</small><strong>${report.scores.security}/100</strong></div>
    <div class="kpi"><small>Quality Score</small><strong>${report.scores.quality}/100</strong></div>
    <div class="kpi"><small>Critical / High</small><strong>${report.counts.critical} / ${report.counts.high}</strong></div>
  </div>
  <section class="card"><h3>Executive Summary</h3><p>${escapeHtml(report.summary)}</p></section>
  ${findingBlocks}
</main>
</body>
</html>`;
}

export function generateSarifReport(report: AuditReport): string {
  const levelMap: Record<string, "error" | "warning" | "note"> = {
    critical: "error",
    high: "error",
    medium: "warning",
    low: "note",
    info: "note",
  };

  const results = report.findings
    .filter((f) => f.status !== "dismissed")
    .map((f) => ({
      ruleId: f.ruleId ?? f.cwe ?? f.id,
      level: levelMap[f.severity] ?? "warning",
      message: {
        text: `${f.title}: ${f.description} Fix: ${f.fixSummary}`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: f.file },
            region: {
              startLine: Math.max(1, f.lineStart),
              endLine: Math.max(1, f.lineEnd),
            },
          },
        },
      ],
    }));

  const sarif = {
    $schema:
      "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "CodeGuard AI",
            version: "1.0.0",
            informationUri: "https://owasp.org/www-project-top-ten/",
          },
        },
        results,
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}

export function generateGitHubWorkflowYaml(projectName: string): string {
  const slug = projectName.replace(/[^a-zA-Z0-9-_]/g, "-") || "project";
  return `# Generated by CodeGuard AI for ${slug}
# Place at .github/workflows/codeguard.yml in your repository.
name: CodeGuard Security & Audit Gate

on:
  pull_request:
  push:
    branches: [main, master]

permissions:
  contents: read
  security-events: write

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Run Semgrep OWASP & Security rules (SARIF)
        uses: semgrep/semgrep-action@v1
        with:
          config: p/owasp-top-ten
          generateSarif: "1"

      - name: Upload SARIF report to GitHub Security tab
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: semgrep.sarif
`;
}

export function openPrintableReport(report: AuditReport): void {
  const html = generateHtmlReport(report);
  const win = window.open("", "_blank");
  if (!win) return;
  win.document.write(html);
  win.document.close();
  setTimeout(() => win.print(), 300);
}

export function triggerFileDownload(
  content: string | Blob,
  filename: string,
  mimeType: string
): void {
  const blob =
    content instanceof Blob ? content : new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
