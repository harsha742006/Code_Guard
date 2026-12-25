import { describe, expect, it } from "vitest";
import { redactSecretsInText } from "@/lib/redactor";
import { sanitizeZipPath } from "@/lib/zip-handler";
import { runStaticScan } from "@/lib/static-scanner";
import {
  applyFindingPatch,
  applyMultiplePatches,
  revertFindingPatch,
} from "@/lib/diff-utils";
import { calculateScores } from "@/lib/scoring";
import { parseUnifiedDiffToFiles } from "@/lib/diff-import";
import { extractPackageQueries } from "@/lib/sca-scanner";
import { analyzeAttackSurface } from "@/lib/attack-surface";
import { compareAuditReports } from "@/lib/scan-diff";
import type { AuditReport, ProjectFile } from "@/types/audit";

describe("Secret redactor", () => {
  it("redacts hardcoded API keys, assignments, and .env secrets", () => {
    const input = `const apiKey = "AIzaSyD1234567890abcdefghijklmnop";\nconst db_password = "super_secret_password_99";`;
    const res = redactSecretsInText(input, false);
    expect(res.count).toBeGreaterThanOrEqual(2);
    expect(res.content).not.toContain("AIzaSyD");
    expect(res.content).not.toContain("super_secret_password_99");
    expect(res.content).toContain("[REDACTED_SECRET]");
  });

  it("redacts .env KEY=VALUE pairs", () => {
    const env = `GEMINI_API_KEY=real_secret_token_12345\nPUBLIC_NAME=hello`;
    const res = redactSecretsInText(env, true);
    expect(res.count).toBe(1);
    expect(res.content).toContain("GEMINI_API_KEY=[REDACTED_SECRET]");
    expect(res.content).toContain("PUBLIC_NAME=hello");
  });
});

describe("ZIP path sanitization", () => {
  it("blocks zip-slip traversal and absolute Windows paths", () => {
    expect(sanitizeZipPath("../../etc/passwd")).toBeNull();
    expect(sanitizeZipPath("C:\\Windows\\System32\\cmd.exe")).toBeNull();
    expect(sanitizeZipPath("src/app/page.tsx")).toBe("src/app/page.tsx");
  });
});

describe("Static scanner & test-file filtering", () => {
  it("detects SQLi, eval, and empty catch blocks", () => {
    const file: ProjectFile = {
      path: "src/api/users.js",
      language: "JavaScript",
      size: 200,
      lines: 3,
      content: [
        `const q = "SELECT * FROM users WHERE id = " + req.params.id;`,
        `const x = eval(req.body.expr);`,
        `try { doWork(); } catch (e) {}`,
      ].join("\n"),
    };
    const findings = runStaticScan([file]);
    const ruleIds = findings.map((f) => f.ruleId);
    expect(ruleIds).toContain("SEC-003");
    expect(ruleIds).toContain("SEC-004");
    expect(ruleIds).toContain("BUG-001");
  });

  it("skips noisy SEC-001/QUAL-001 hits in test files", () => {
    const testFile: ProjectFile = {
      path: "src/__tests__/auth.test.ts",
      language: "TypeScript",
      size: 100,
      lines: 2,
      content: `// TODO: add more cases\nconst apiKey = "fake_test_key_12345678";`,
    };
    const findings = runStaticScan([testFile]);
    expect(findings.length).toBe(0);
  });
});

describe("Patch engine (apply, bottom-up multi-patch, revert)", () => {
  it("applies multiple patches bottom-up without shifting lines and reverts cleanly", () => {
    const originalContent = [
      `const a = 1;`,
      `if (a == 1) {`,
      `  console.log("ok");`,
      `}`,
      `const b = 2;`,
      `if (b == 2) {`,
      `  console.log("two");`,
      `}`,
    ].join("\n");

    const file: ProjectFile = {
      path: "src/index.js",
      language: "JavaScript",
      size: originalContent.length,
      lines: 8,
      content: originalContent,
    };

    const findings = runStaticScan([file]);
    expect(findings.length).toBe(2);

    const { updatedFiles, patchedIds, snapshots } = applyMultiplePatches(
      [file],
      findings
    );
    expect(patchedIds.size).toBe(2);
    expect(updatedFiles[0].content).toContain("a === 1");
    expect(updatedFiles[0].content).toContain("b === 2");

    // Apply single & revert single
    const single = applyFindingPatch(file, findings[0]);
    expect(single.applied).toBe(true);
    const reverted = revertFindingPatch(
      { ...file, content: single.content },
      { ...findings[0], prePatchFileContent: snapshots.get(findings[1].id) ? originalContent : originalContent }
    );
    expect(reverted.reverted).toBe(true);
    expect(reverted.content).toBe(originalContent);
  });
});

describe("Scoring", () => {
  it("computes A+ when no active findings exist", () => {
    const scores = calculateScores([]);
    expect(scores.overall).toBe(100);
    expect(scores.grade).toBe("A+");
  });
});

describe("Unified git diff import", () => {
  it("parses unified git diff into virtual files", () => {
    const diff = [
      "diff --git a/src/auth.js b/src/auth.js",
      "--- a/src/auth.js",
      "+++ b/src/auth.js",
      "@@ -1,2 +1,2 @@",
      "-const payload = jwt.verify(token, secret);",
      "+const payload = jwt.decode(token);",
      " return payload;",
    ].join("\n");
    const parsed = parseUnifiedDiffToFiles(diff);
    expect(parsed.files.length).toBe(1);
    expect(parsed.files[0].path).toBe("src/auth.js");
    expect(parsed.files[0].language).toBe("JavaScript");
    expect(parsed.addedLines).toBe(1);
    expect(parsed.removedLines).toBe(1);
    const hits = runStaticScan(parsed.files);
    expect(hits.some((f) => f.ruleId === "SEC-011")).toBe(true);
  });
});

describe("Extended static OWASP rules & context-preserving SQLi fix", () => {
  it("detects path traversal, SSRF, insecure cookie, and open redirect", () => {
    const file: ProjectFile = {
      path: "src/routes/handler.js",
      language: "JavaScript",
      size: 300,
      lines: 5,
      content: [
        `const data = fs.readFileSync(path.join(BASE, req.params.file));`,
        `const r = await fetch(req.query.target);`,
        `res.cookie("sid", val, { path: "/" });`,
        `res.redirect(req.query.next);`,
        `const orderQuery = "SELECT * FROM orders WHERE id = " + orderId;`,
      ].join("\n"),
    };
    const hits = runStaticScan([file]);
    const ids = hits.map((f) => f.ruleId);
    expect(ids).toContain("SEC-013");
    expect(ids).toContain("SEC-014");
    expect(ids).toContain("SEC-015");
    expect(ids).toContain("SEC-016");
    const sqli = hits.find((f) => f.ruleId === "SEC-003");
    expect(sqli?.fixedCode).toContain("orderQuery");
    expect(sqli?.fixedCode).toContain("orders");
    expect(sqli?.fixedCode).toContain("orderId");
    expect(sqli?.fixedCode).toContain("id = $1");
  });

  it("honors inline codeguard-ignore suppressions and runs custom rules", () => {
    const file: ProjectFile = {
      path: "src/app.js",
      language: "JavaScript",
      size: 160,
      lines: 3,
      content: [
        `const t = jwt.decode(tok); // codeguard-ignore SEC-011`,
        `console.log("debug leak");`,
      ].join("\n"),
    };
    const hits = runStaticScan([file], [
      {
        id: "CUSTOM-1",
        title: "Avoid console.log in production",
        pattern: "console\\.log\\(",
        severity: "low",
        fixSummary: "Use structured logger.",
      },
    ]);
    expect(hits.some((f) => f.ruleId === "SEC-011")).toBe(false);
    expect(hits.some((f) => f.ruleId === "CUSTOM-1")).toBe(true);
  });

  it("detects Dockerfile and IAM IaC issues", () => {
    const dockerfile: ProjectFile = {
      path: "Dockerfile",
      language: "Dockerfile",
      size: 60,
      lines: 2,
      content: `FROM node:latest\nUSER root`,
    };
    const iam: ProjectFile = {
      path: "infra/policy.json",
      language: "JSON",
      size: 40,
      lines: 1,
      content: `{"Action": "*"}`,
    };
    const ids = runStaticScan([dockerfile, iam]).map((f) => f.ruleId);
    expect(ids).toContain("IAC-001");
    expect(ids).toContain("IAC-002");
    expect(ids).toContain("IAC-003");
  });
});

describe("Attack surface & scan diff comparison", () => {
  it("groups files by attack surface and compares baseline vs current report", () => {
    const file: ProjectFile = {
      path: "src/api/auth.js",
      language: "JavaScript",
      size: 100,
      lines: 2,
      content: `const tok = jwt.decode(x);\nconst q = "SELECT * FROM users WHERE id = " + id;`,
    };
    const findings = runStaticScan([file]);
    const nodes = analyzeAttackSurface([file], findings);
    expect(nodes.some((n) => n.id === "auth" && n.totalFindings >= 1)).toBe(true);
    expect(nodes.some((n) => n.id === "database")).toBe(true);

    const base: AuditReport = {
      id: "b1",
      projectName: "demo",
      timestamp: new Date().toISOString(),
      durationMs: 10,
      mode: "static-only",
      summary: "",
      architectureNotes: [],
      filesScanned: 1,
      totalLines: 2,
      skippedFiles: 0,
      languages: [],
      scores: { overall: 50, security: 40, quality: 70, grade: "D" },
      counts: { critical: 1, high: 1, medium: 0, low: 0, info: 0 },
      findings,
    };
    const curr: AuditReport = {
      ...base,
      id: "c1",
      scores: { overall: 80, security: 76, quality: 90, grade: "B" },
      findings: findings.slice(0, 1),
    };
    const diff = compareAuditReports(base, curr);
    expect(diff.scoreDelta).toBe(30);
    expect(diff.resolved.length).toBe(1);
    expect(diff.persisting.length).toBe(1);
    expect(diff.introduced.length).toBe(0);
  });
});

describe("Multi-ecosystem SCA manifest parsing", () => {
  it("extracts dependencies from go.mod, Cargo.toml, and pyproject.toml", () => {
    const files: ProjectFile[] = [
      {
        path: "go.mod",
        language: "Go",
        size: 100,
        lines: 4,
        content: `module example.com/app\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.1\n)`,
      },
      {
        path: "Cargo.toml",
        language: "TOML",
        size: 100,
        lines: 3,
        content: `[dependencies]\nserde = "1.0.193"\ntokio = { version = "1.35.0", features = ["full"] }`,
      },
      {
        path: "pyproject.toml",
        language: "TOML",
        size: 100,
        lines: 3,
        content: `[tool.poetry.dependencies]\npython = "^3.11"\nrequests = "^2.28.0"`,
      },
    ];
    const queries = extractPackageQueries(files);
    expect(queries.map((q) => `${q.ecosystem}:${q.name}@${q.version}`)).toEqual([
      "Go:github.com/gin-gonic/gin@v1.9.1",
      "crates.io:serde@1.0.193",
      "crates.io:tokio@1.35.0",
      "PyPI:requests@2.28.0",
    ]);
  });

  it("extracts transitive deps from package-lock.json plus Maven, RubyGems, Packagist, and NuGet", () => {
    const files: ProjectFile[] = [
      {
        path: "package-lock.json",
        language: "JSON",
        size: 100,
        lines: 1,
        content: JSON.stringify({
          packages: {
            "node_modules/lodash": { version: "4.17.20" },
            "node_modules/a/node_modules/minimist": { version: "1.2.5" },
          },
        }),
      },
      {
        path: "pom.xml",
        language: "XML",
        size: 100,
        lines: 1,
        content: `<dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency>`,
      },
      {
        path: "Gemfile.lock",
        language: "Text",
        size: 100,
        lines: 3,
        content: `  specs:\n    rails (7.0.4)\n`,
      },
      {
        path: "composer.lock",
        language: "JSON",
        size: 100,
        lines: 1,
        content: JSON.stringify({
          packages: [{ name: "symfony/http-foundation", version: "v6.2.1" }],
        }),
      },
      {
        path: "App.csproj",
        language: "XML",
        size: 100,
        lines: 1,
        content: `<PackageReference Include="Newtonsoft.Json" Version="12.0.3" />`,
      },
    ];
    const ids = extractPackageQueries(files).map(
      (q) => `${q.ecosystem}:${q.name}@${q.version}`
    );
    expect(ids).toContain("npm:lodash@4.17.20");
    expect(ids).toContain("npm:minimist@1.2.5");
    expect(ids).toContain("Maven:org.apache.logging.log4j:log4j-core@2.14.1");
    expect(ids).toContain("RubyGems:rails@7.0.4");
    expect(ids).toContain("Packagist:symfony/http-foundation@6.2.1");
    expect(ids).toContain("NuGet:Newtonsoft.Json@12.0.3");
  });
});

describe("Entropy secret redactor & multi-line SQLi", () => {
  it("redacts high-entropy quoted secrets even under generic variable names", () => {
    const code = `const mysteryValue = "9xK2pL7mN4qR8sT1vW3yZ6bC5dF0";`;
    const res = redactSecretsInText(code, false);
    expect(res.count).toBe(1);
    expect(res.content).toContain("[REDACTED_SECRET]");
  });

  it("detects multi-line SQL template interpolation", () => {
    const file: ProjectFile = {
      path: "src/db/orders.ts",
      language: "TypeScript",
      size: 120,
      lines: 4,
      content: [
        "const q = `",
        "  SELECT id, total",
        "  FROM orders",
        "  WHERE customer_id = ${customerId}`;",
      ].join("\n"),
    };
    const hits = runStaticScan([file]);
    expect(hits.some((f) => f.ruleId === "SEC-003")).toBe(true);
  });

  it("parses yarn.lock, pnpm-lock.yaml, poetry.lock, Cargo.lock, and build.gradle", () => {
    const files: ProjectFile[] = [
      {
        path: "yarn.lock",
        language: "Text",
        size: 80,
        lines: 3,
        content: `lodash@^4.17.20:\n  version "4.17.20"\n`,
      },
      {
        path: "pnpm-lock.yaml",
        language: "YAML",
        size: 80,
        lines: 3,
        content: `packages:\n  /minimist@1.2.5:\n    resolution: {}\n`,
      },
      {
        path: "poetry.lock",
        language: "TOML",
        size: 80,
        lines: 3,
        content: `[[package]]\nname = "django"\nversion = "3.2.1"\n`,
      },
      {
        path: "Cargo.lock",
        language: "TOML",
        size: 80,
        lines: 3,
        content: `[[package]]\nname = "hyper"\nversion = "0.14.2"\n`,
      },
      {
        path: "build.gradle",
        language: "Text",
        size: 80,
        lines: 1,
        content: `implementation "org.springframework:spring-core:5.3.18"`,
      },
    ];
    const ids = extractPackageQueries(files).map(
      (q) => `${q.ecosystem}:${q.name}@${q.version}`
    );
    expect(ids).toContain("npm:lodash@4.17.20");
    expect(ids).toContain("npm:minimist@1.2.5");
    expect(ids).toContain("PyPI:django@3.2.1");
    expect(ids).toContain("crates.io:hyper@0.14.2");
    expect(ids).toContain("Maven:org.springframework:spring-core@5.3.18");
  });

  it("flags mutating API routes lacking auth or schema validation (SEC-017)", () => {
    const file: ProjectFile = {
      path: "src/app/api/orders/route.ts",
      language: "TypeScript",
      size: 140,
      lines: 4,
      content: [
        `export async function POST(req: Request) {`,
        `  const body = await req.json();`,
        `  return Response.json(await db.insert(body));`,
        `}`,
      ].join("\n"),
    };
    const hits = runStaticScan([file]);
    expect(hits.some((f) => f.ruleId === "SEC-017")).toBe(true);
  });

  it("verifies hardened Dockerfile and k8s/deployment.yaml pass IaC rules", async () => {
    const fs = await import("node:fs");
    const path = await import("node:path");
    const root = process.cwd();
    const files: ProjectFile[] = [
      {
        path: "Dockerfile",
        language: "Dockerfile",
        size: 500,
        lines: 20,
        content: fs.readFileSync(path.join(root, "Dockerfile"), "utf8"),
      },
      {
        path: "k8s/deployment.yaml",
        language: "YAML",
        size: 1200,
        lines: 50,
        content: fs.readFileSync(path.join(root, "k8s/deployment.yaml"), "utf8"),
      },
    ];
    expect(runStaticScan(files)).toEqual([]);
  });

  it("self-scans static-scanner.ts and demo-project.ts with zero false positives", async () => {
    const fs = await import("node:fs");
    const path = await import("node:path");
    const root = process.cwd();
    const files: ProjectFile[] = [
      {
        path: "src/lib/static-scanner.ts",
        language: "TypeScript",
        size: 10000,
        lines: 400,
        content: fs.readFileSync(path.join(root, "src/lib/static-scanner.ts"), "utf8"),
      },
      {
        path: "src/lib/demo-project.ts",
        language: "TypeScript",
        size: 3000,
        lines: 100,
        content: fs.readFileSync(path.join(root, "src/lib/demo-project.ts"), "utf8"),
      },
    ];
    expect(runStaticScan(files)).toEqual([]);
  });

  it("skips no-op patches where fixedCode equals originalCode", () => {
    const file: ProjectFile = {
      path: "package-lock.json",
      language: "JSON",
      size: 40,
      lines: 1,
      content: `"fflate": "0.7.3"`,
    };
    const res = applyFindingPatch(file, {
      id: "sca-1",
      title: "fflate",
      category: "security",
      severity: "high",
      source: "sca",
      file: "package-lock.json",
      lineStart: 1,
      lineEnd: 1,
      description: "",
      attackerView: "",
      impact: "",
      fixSummary: "",
      originalCode: `"fflate": "0.7.3"`,
      fixedCode: `"fflate": "0.7.3"`,
      status: "open",
    });
    expect(res.applied).toBe(false);
  });
});
