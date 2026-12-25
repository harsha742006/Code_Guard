import type { Finding, ProjectFile, Severity } from "@/types/audit";

export type ScaEcosystem =
  | "npm"
  | "PyPI"
  | "Go"
  | "crates.io"
  | "Maven"
  | "RubyGems"
  | "Packagist"
  | "NuGet";

export interface PackageQuery {
  name: string;
  version: string;
  ecosystem: ScaEcosystem;
  file: string;
  line: number;
  rawLine: string;
}

interface OsvVuln {
  id: string;
  summary?: string;
  aliases?: string[];
  severity?: { type: string; score: string }[];
  database_specific?: { severity?: string };
  affected?: {
    ranges?: {
      events?: { introduced?: string; fixed?: string }[];
    }[];
  }[];
}

function cleanSemver(raw: string): string | null {
  const cleaned = raw.trim().replace(/^[~^=<>!v]+/, "").split(/\s+/)[0];
  if (
    !cleaned ||
    cleaned === "*" ||
    cleaned.startsWith("file:") ||
    cleaned.startsWith("git") ||
    cleaned.startsWith("workspace:")
  ) {
    return null;
  }
  const match = cleaned.match(/^(\d+\.\d+\.\d+)/);
  return match ? match[1] : null;
}

function parsePackageJson(file: ProjectFile): PackageQuery[] {
  const queries: PackageQuery[] = [];
  try {
    const pkg = JSON.parse(file.content) as {
      dependencies?: Record<string, string>;
      devDependencies?: Record<string, string>;
    };
    const lines = file.content.split(/\r?\n/);
    const allDeps = {
      ...(pkg.dependencies ?? {}),
      ...(pkg.devDependencies ?? {}),
    };

    for (const [name, rawVer] of Object.entries(allDeps)) {
      const version = cleanSemver(String(rawVer));
      if (!version) continue;
      const lineIdx = lines.findIndex((l) => l.includes(`"${name}"`));
      queries.push({
        name,
        version,
        ecosystem: "npm",
        file: file.path,
        line: lineIdx >= 0 ? lineIdx + 1 : 1,
        rawLine: lineIdx >= 0 ? lines[lineIdx] : `"${name}": "${rawVer}"`,
      });
    }
  } catch {
    // Malformed package.json
  }
  return queries;
}

function parsePackageLockJson(file: ProjectFile): PackageQuery[] {
  const queries: PackageQuery[] = [];
  try {
    const lock = JSON.parse(file.content) as {
      packages?: Record<string, { version?: string }>;
      dependencies?: Record<string, { version?: string }>;
    };
    // Lockfile v2 / v3 (includes transitive deps)
    if (lock.packages) {
      for (const [pkgPath, meta] of Object.entries(lock.packages)) {
        if (!pkgPath.includes("node_modules/") || !meta?.version) continue;
        const name = pkgPath.split("node_modules/").pop();
        const version = cleanSemver(meta.version);
        if (!name || !version) continue;
        queries.push({
          name,
          version,
          ecosystem: "npm",
          file: file.path,
          line: 1,
          rawLine: `"${name}": "${meta.version}"`,
        });
      }
    } else if (lock.dependencies) {
      for (const [name, meta] of Object.entries(lock.dependencies)) {
        const version = meta?.version ? cleanSemver(meta.version) : null;
        if (!version) continue;
        queries.push({
          name,
          version,
          ecosystem: "npm",
          file: file.path,
          line: 1,
          rawLine: `"${name}": "${meta.version}"`,
        });
      }
    }
  } catch {
    // Malformed lockfile
  }
  return queries;
}

function parseRequirementsTxt(file: ProjectFile): PackageQuery[] {
  const queries: PackageQuery[] = [];
  const lines = file.content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line || line.startsWith("#") || line.startsWith("-")) continue;
    const match = line.match(
      /^([A-Za-z0-9_.\-]+)\s*(?:==|>=|~=)\s*([0-9]+(?:\.[0-9]+){1,2})/
    );
    if (match) {
      queries.push({
        name: match[1],
        version: match[2],
        ecosystem: "PyPI",
        file: file.path,
        line: i + 1,
        rawLine: lines[i],
      });
    }
  }
  return queries;
}

function parsePyprojectToml(file: ProjectFile): PackageQuery[] {
  const queries: PackageQuery[] = [];
  const lines = file.content.split(/\r?\n/);
  let inDeps = false;

  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (/^\[/.test(trimmed)) {
      inDeps =
        trimmed === "[tool.poetry.dependencies]" ||
        trimmed === "[project]" ||
        trimmed === "[project.dependencies]";
      continue;
    }
    if (!inDeps || !trimmed || trimmed.startsWith("#")) continue;

    const pepMatch = trimmed.match(
      /["']([A-Za-z0-9_.\-]+)\s*(?:==|>=|~=)\s*([0-9]+(?:\.[0-9]+){1,2})[^"']*["']/
    );
    if (pepMatch) {
      queries.push({
        name: pepMatch[1],
        version: pepMatch[2],
        ecosystem: "PyPI",
        file: file.path,
        line: i + 1,
        rawLine: lines[i],
      });
      continue;
    }

    const poetryMatch = trimmed.match(
      /^([A-Za-z0-9_.\-]+)\s*=\s*["'][\^~=<>]*([0-9]+(?:\.[0-9]+){1,2})["']/
    );
    if (poetryMatch && poetryMatch[1].toLowerCase() !== "python") {
      queries.push({
        name: poetryMatch[1],
        version: poetryMatch[2],
        ecosystem: "PyPI",
        file: file.path,
        line: i + 1,
        rawLine: lines[i],
      });
    }
  }
  return queries;
}

function parseGoMod(file: ProjectFile): PackageQuery[] {
  const queries: PackageQuery[] = [];
  const lines = file.content.split(/\r?\n/);
  let inRequireBlock = false;

  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith("//")) continue;
    if (/^require\s*\($/.test(trimmed)) {
      inRequireBlock = true;
      continue;
    }
    if (inRequireBlock && trimmed === ")") {
      inRequireBlock = false;
      continue;
    }

    const lineBody = trimmed.replace(/^require\s+/, "");
    const match = lineBody.match(/^([A-Za-z0-9.\-_/]+)\s+(v[0-9]+\.[0-9]+\.[0-9]+)/);
    if (match && (inRequireBlock || trimmed.startsWith("require "))) {
      queries.push({
        name: match[1],
        version: match[2],
        ecosystem: "Go",
        file: file.path,
        line: i + 1,
        rawLine: lines[i],
      });
    }
  }
  return queries;
}

function parseCargoToml(file: ProjectFile): PackageQuery[] {
  const queries: PackageQuery[] = [];
  const lines = file.content.split(/\r?\n/);
  let inDeps = false;

  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (/^\[/.test(trimmed)) {
      inDeps = /^\[(?:dev-|build-)?dependencies\]$/.test(trimmed);
      continue;
    }
    if (!inDeps || !trimmed || trimmed.startsWith("#")) continue;

    const simple = trimmed.match(
      /^([A-Za-z0-9_\-]+)\s*=\s*["'][\^~=]*(\d+\.\d+\.\d+)["']/
    );
    const table = trimmed.match(
      /^([A-Za-z0-9_\-]+)\s*=\s*\{[^}]*version\s*=\s*["'][\^~=]*(\d+\.\d+\.\d+)["']/
    );
    const m = simple ?? table;
    if (m) {
      queries.push({
        name: m[1],
        version: m[2],
        ecosystem: "crates.io",
        file: file.path,
        line: i + 1,
        rawLine: lines[i],
      });
    }
  }
  return queries;
}

function parsePomXml(file: ProjectFile): PackageQuery[] {
  const queries: PackageQuery[] = [];
  const depBlocks = file.content.match(/<dependency>[\s\S]*?<\/dependency>/g) ?? [];
  for (const block of depBlocks) {
    const group = block.match(/<groupId>\s*([^<\s]+)\s*<\/groupId>/)?.[1];
    const artifact = block.match(/<artifactId>\s*([^<\s]+)\s*<\/artifactId>/)?.[1];
    const version = block.match(/<version>\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?)\s*<\/version>/)?.[1];
    if (group && artifact && version) {
      queries.push({
        name: `${group}:${artifact}`,
        version,
        ecosystem: "Maven",
        file: file.path,
        line: 1,
        rawLine: `<version>${version}</version> <!-- ${group}:${artifact} -->`,
      });
    }
  }
  return queries;
}

function parseGemfileLock(file: ProjectFile): PackageQuery[] {
  const queries: PackageQuery[] = [];
  const lines = file.content.split(/\r?\n/);
  let inSpecs = false;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.trim() === "specs:") {
      inSpecs = true;
      continue;
    }
    if (inSpecs && line && !line.startsWith(" ")) {
      inSpecs = false;
    }
    if (!inSpecs) continue;
    const match = line.match(/^\s{4}([A-Za-z0-9_\-.]+)\s+\(([0-9]+\.[0-9]+(?:\.[0-9]+)?)\)/);
    if (match) {
      queries.push({
        name: match[1],
        version: match[2],
        ecosystem: "RubyGems",
        file: file.path,
        line: i + 1,
        rawLine: line.trim(),
      });
    }
  }
  return queries;
}

function parseComposerLock(file: ProjectFile): PackageQuery[] {
  const queries: PackageQuery[] = [];
  try {
    const lock = JSON.parse(file.content) as {
      packages?: { name?: string; version?: string }[];
    };
    for (const pkg of lock.packages ?? []) {
      const version = pkg.version ? cleanSemver(pkg.version) : null;
      if (!pkg.name || !version) continue;
      queries.push({
        name: pkg.name,
        version,
        ecosystem: "Packagist",
        file: file.path,
        line: 1,
        rawLine: `"${pkg.name}": "${pkg.version}"`,
      });
    }
  } catch {
    // Malformed composer.lock
  }
  return queries;
}

function parseCsproj(file: ProjectFile): PackageQuery[] {
  const queries: PackageQuery[] = [];
  const lines = file.content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const match = lines[i].match(
      /<PackageReference\s+[^>]*Include=["']([^"']+)["'][^>]*Version=["']([0-9]+\.[0-9]+(?:\.[0-9]+)?)["']/i
    );
    if (match) {
      queries.push({
        name: match[1],
        version: match[2],
        ecosystem: "NuGet",
        file: file.path,
        line: i + 1,
        rawLine: lines[i],
      });
    }
  }
  return queries;
}

function parseYarnLock(file: ProjectFile): PackageQuery[] {
  const queries: PackageQuery[] = [];
  const lines = file.content.split(/\r?\n/);
  let currentPkg: string | null = null;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line.trim() || line.trim().startsWith("#")) continue;
    // Header line (yarn v1: lodash@^4.17.20: or berry: "lodash@npm:^4.17.20":)
    if (!line.startsWith(" ") && line.trim().endsWith(":")) {
      const cleaned = line.trim().replace(/^["']|["']:$/g, "").replace(/:$/, "");
      const firstSpec = cleaned.split(",")[0].trim().replace(/^["']|["']$/g, "");
      const atIdx = firstSpec.lastIndexOf("@");
      if (atIdx > 0) {
        currentPkg = firstSpec.slice(0, atIdx).replace(/^npm:/, "");
      } else {
        currentPkg = null;
      }
      continue;
    }
    const verMatch = currentPkg
      ? line.match(/^\s+version\s*[: ]\s*["']?([0-9]+\.[0-9]+\.[0-9]+)/)
      : null;
    if (verMatch && currentPkg) {
      queries.push({
        name: currentPkg,
        version: verMatch[1],
        ecosystem: "npm",
        file: file.path,
        line: i + 1,
        rawLine: `${currentPkg}@${verMatch[1]}`,
      });
      currentPkg = null;
    }
  }
  return queries;
}

function parsePnpmLock(file: ProjectFile): PackageQuery[] {
  const queries: PackageQuery[] = [];
  const lines = file.content.split(/\r?\n/);
  let inPackages = false;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (/^packages:\s*$/.test(line)) {
      inPackages = true;
      continue;
    }
    if (inPackages && line && !line.startsWith(" ")) {
      inPackages = false;
    }
    if (!inPackages) continue;
    // Matches `/lodash@4.17.21:` or `'lodash@4.17.21':` or `/@scope/pkg@1.2.3:`
    const m = line.match(/^\s{2}['"]?\/?((?:@[^/@\s]+\/)?[^/@\s(]+)@([0-9]+\.[0-9]+\.[0-9]+)/);
    if (m) {
      queries.push({
        name: m[1],
        version: m[2],
        ecosystem: "npm",
        file: file.path,
        line: i + 1,
        rawLine: line.trim(),
      });
    }
  }
  return queries;
}

function parseTomlPackageLock(
  file: ProjectFile,
  ecosystem: "PyPI" | "crates.io"
): PackageQuery[] {
  const queries: PackageQuery[] = [];
  const blocks = file.content.split(/\[\[package\]\]/);
  for (let i = 1; i < blocks.length; i++) {
    const name = blocks[i].match(/^\s*name\s*=\s*["']([^"']+)["']/m)?.[1];
    const version = blocks[i].match(/^\s*version\s*=\s*["']([0-9]+\.[0-9]+(?:\.[0-9]+)?)["']/m)?.[1];
    if (name && version) {
      queries.push({
        name,
        version,
        ecosystem,
        file: file.path,
        line: 1,
        rawLine: `${name} = "${version}"`,
      });
    }
  }
  return queries;
}

function parseGradle(file: ProjectFile): PackageQuery[] {
  const queries: PackageQuery[] = [];
  const lines = file.content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(
      /(?:implementation|api|compileOnly|runtimeOnly|testImplementation)\s*\(?\s*["']([^:"'\s]+):([^:"'\s]+):([0-9]+\.[0-9]+(?:\.[0-9]+)?)["']/
    );
    if (m) {
      queries.push({
        name: `${m[1]}:${m[2]}`,
        version: m[3],
        ecosystem: "Maven",
        file: file.path,
        line: i + 1,
        rawLine: lines[i],
      });
    }
  }
  return queries;
}

export function extractPackageQueries(files: ProjectFile[]): PackageQuery[] {
  const seen = new Set<string>();
  const rawQueries: PackageQuery[] = [];

  for (const file of files) {
    const base = file.path.split("/").pop()?.toLowerCase() ?? "";
    if (base === "package.json") {
      rawQueries.push(...parsePackageJson(file));
    } else if (base === "package-lock.json") {
      rawQueries.push(...parsePackageLockJson(file));
    } else if (base === "yarn.lock") {
      rawQueries.push(...parseYarnLock(file));
    } else if (base === "pnpm-lock.yaml") {
      rawQueries.push(...parsePnpmLock(file));
    } else if (base === "requirements.txt") {
      rawQueries.push(...parseRequirementsTxt(file));
    } else if (base === "pyproject.toml") {
      rawQueries.push(...parsePyprojectToml(file));
    } else if (base === "poetry.lock") {
      rawQueries.push(...parseTomlPackageLock(file, "PyPI"));
    } else if (base === "go.mod") {
      rawQueries.push(...parseGoMod(file));
    } else if (base === "cargo.toml") {
      rawQueries.push(...parseCargoToml(file));
    } else if (base === "cargo.lock") {
      rawQueries.push(...parseTomlPackageLock(file, "crates.io"));
    } else if (base === "pom.xml") {
      rawQueries.push(...parsePomXml(file));
    } else if (base === "build.gradle" || base === "build.gradle.kts") {
      rawQueries.push(...parseGradle(file));
    } else if (base === "gemfile.lock") {
      rawQueries.push(...parseGemfileLock(file));
    } else if (base === "composer.lock") {
      rawQueries.push(...parseComposerLock(file));
    } else if (base.endsWith(".csproj")) {
      rawQueries.push(...parseCsproj(file));
    }
  }

  // Deduplicate exact ecosystem:name@version
  return rawQueries.filter((q) => {
    const key = `${q.ecosystem}:${q.name}@${q.version}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function mapOsvSeverity(v: OsvVuln): Severity {
  const dbSev = v.database_specific?.severity?.toUpperCase();
  if (dbSev === "CRITICAL") return "critical";
  if (dbSev === "HIGH") return "high";
  if (dbSev === "MODERATE" || dbSev === "MEDIUM") return "medium";
  if (dbSev === "LOW") return "low";
  return "high";
}

function findFixedVersion(v: OsvVuln): string | null {
  for (const aff of v.affected ?? []) {
    for (const rng of aff.ranges ?? []) {
      for (const ev of rng.events ?? []) {
        if (ev.fixed) return ev.fixed;
      }
    }
  }
  return null;
}

function buildUpgradeLine(pkg: PackageQuery, fixedVer: string): string {
  if (pkg.ecosystem === "Go") {
    const normalized = fixedVer.startsWith("v") ? fixedVer : `v${fixedVer}`;
    return pkg.rawLine.replace(pkg.version, normalized);
  }
  return pkg.rawLine.includes(pkg.version)
    ? pkg.rawLine.replace(pkg.version, fixedVer)
    : `${pkg.name}==${fixedVer}`;
}

export async function runScaScan(
  files: ProjectFile[]
): Promise<{ findings: Finding[]; packagesChecked: number }> {
  const queries = extractPackageQueries(files).slice(0, 1000);
  if (queries.length === 0) {
    return { findings: [], packagesChecked: 0 };
  }

  const findings: Finding[] = [];
  let counter = 1;
  let totalChecked = 0;

  // Query OSV.dev in chunks of 100
  for (let offset = 0; offset < queries.length; offset += 100) {
    const batch = queries.slice(offset, offset + 100);
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 7000);

    try {
      const res = await fetch("https://api.osv.dev/v1/querybatch", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        signal: controller.signal,
        body: JSON.stringify({
          queries: batch.map((q) => ({
            version: q.version,
            package: { name: q.name, ecosystem: q.ecosystem },
          })),
        }),
      });

      if (!res.ok) continue;

      const data = (await res.json()) as {
        results?: { vulns?: OsvVuln[] }[];
      };
      totalChecked += batch.length;

      (data.results ?? []).forEach((item, idx) => {
        const vulns = item.vulns ?? [];
        if (vulns.length === 0) return;

        const pkg = batch[idx];
        const topVuln = vulns[0];
        const fixedVer = findFixedVersion(topVuln);
        const sev = mapOsvSeverity(topVuln);
        const cve =
          topVuln.aliases?.find((a) => a.startsWith("CVE-")) ?? topVuln.id;

        findings.push({
          id: `sca-${counter++}`,
          title: `Vulnerable dependency: ${pkg.name}@${pkg.version} (${cve})`,
          category: "security",
          severity: sev,
          source: "sca",
          ruleId: topVuln.id,
          cwe: "CWE-1395",
          owasp: "A06:2021 Vulnerable & Outdated Components",
          file: pkg.file,
          lineStart: pkg.line,
          lineEnd: pkg.line,
          description: `${pkg.name} (${pkg.ecosystem}) version ${pkg.version} has ${vulns.length} known advisory(ies) in OSV.dev: ${topVuln.summary ?? topVuln.id}.`,
          attackerView:
            "Publicly disclosed dependency vulnerabilities (CVEs) are routinely scanned and abused when reachable in deployed apps.",
          impact: "Known security flaw in direct or transitive third-party dependency.",
          fixSummary: fixedVer
            ? `Upgrade ${pkg.name} to version ${fixedVer} or later.`
            : `Upgrade ${pkg.name} to the latest patched release and regenerate your lockfile.`,
          originalCode: pkg.rawLine,
          fixedCode: fixedVer ? buildUpgradeLine(pkg, fixedVer) : pkg.rawLine,
          status: "open",
        });
      });
    } catch {
      // Offline or OSV.dev unreachable — fail gracefully
    } finally {
      clearTimeout(timeout);
    }
  }

  return { findings, packagesChecked: totalChecked };
}
