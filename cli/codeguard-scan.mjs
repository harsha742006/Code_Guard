#!/usr/bin/env node
/**
 * CodeGuard AI — Standalone CLI scanner for local terminals and CI/CD pipelines.
 * Usage:
 *   node cli/codeguard-scan.mjs [target-dir] [--url http://127.0.0.1:3000] [--sarif report.sarif.json] [--fail-on critical,high]
 */
import fs from "node:fs";
import path from "node:path";

const args = process.argv.slice(2);
const targetDir = path.resolve(args.find((a) => !a.startsWith("--")) || ".");
const urlFlag = args.indexOf("--url");
const baseUrl = urlFlag >= 0 ? args[urlFlag + 1] : "http://127.0.0.1:3000";
const sarifFlag = args.indexOf("--sarif");
const sarifOut = sarifFlag >= 0 ? args[sarifFlag + 1] : null;
const failFlag = args.indexOf("--fail-on");
const failLevels = new Set(
  (failFlag >= 0 ? args[failFlag + 1] : "critical,high")
    .split(",")
    .map((s) => s.trim().toLowerCase())
);

const IGNORE_DIRS = new Set([
  "node_modules",
  ".git",
  ".next",
  "dist",
  "build",
  "coverage",
  "__pycache__",
  ".venv",
  "target",
]);

function walk(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (IGNORE_DIRS.has(entry.name)) continue;
      walk(path.join(dir, entry.name), out);
    } else if (entry.isFile() && out.length < 1000) {
      const full = path.join(dir, entry.name);
      const stat = fs.statSync(full);
      if (stat.size > 1024 * 1024) continue;
      const content = fs.readFileSync(full, "utf8");
      if (content.includes("\0")) continue;
      out.push({
        path: path.relative(targetDir, full).replace(/\\/g, "/"),
        content,
        size: content.length,
        lines: content.split(/\r?\n/).length,
      });
    }
  }
  return out;
}

async function main() {
  const files = walk(targetDir);
  if (files.length === 0) {
    console.error("No source files found in", targetDir);
    process.exit(1);
  }

  const res = await fetch(`${baseUrl.replace(/\/+$/, "")}/api/analyze`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      projectName: path.basename(targetDir),
      files,
      enableAi: Boolean(process.env.GEMINI_API_KEY || process.env.OPENAI_API_KEY),
    }),
  });

  if (!res.ok) {
    console.error("CodeGuard API error:", res.status, await res.text());
    process.exit(1);
  }

  const report = await res.json();
  console.log(
    `\nCodeGuard AI — ${report.projectName} | Grade ${report.scores.grade} (${report.scores.overall}/100) | ${report.filesScanned} files`
  );
  console.log(
    `Critical: ${report.counts.critical}  High: ${report.counts.high}  Medium: ${report.counts.medium}  Low: ${report.counts.low}  Info: ${report.counts.info}\n`
  );

  for (const f of report.findings) {
    console.log(
      `[${f.severity.toUpperCase()}] ${f.ruleId ?? f.cwe ?? f.source} ${f.file}:${f.lineStart} — ${f.title}`
    );
  }

  if (sarifOut) {
    const sarif = {
      version: "2.1.0",
      $schema:
        "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
      runs: [
        {
          tool: { driver: { name: "CodeGuard AI", version: "1.0.0" } },
          results: report.findings.map((f) => ({
            ruleId: f.ruleId ?? f.cwe ?? f.id,
            level:
              f.severity === "critical" || f.severity === "high"
                ? "error"
                : f.severity === "medium"
                  ? "warning"
                  : "note",
            message: { text: `${f.title}: ${f.fixSummary}` },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: f.file },
                  region: { startLine: Math.max(1, f.lineStart) },
                },
              },
            ],
          })),
        },
      ],
    };
    fs.writeFileSync(sarifOut, JSON.stringify(sarif, null, 2));
    console.log(`\nWrote SARIF report to ${sarifOut}`);
  }

  const shouldFail = report.findings.some((f) =>
    failLevels.has(String(f.severity).toLowerCase())
  );
  process.exit(shouldFail ? 1 : 0);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
