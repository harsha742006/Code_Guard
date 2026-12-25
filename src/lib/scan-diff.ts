import type { AuditReport, Finding } from "@/types/audit";

export interface ScanComparison {
  baselineName: string;
  baselineDate: string;
  scoreDelta: number;
  gradeFrom: string;
  gradeTo: string;
  resolved: Finding[];
  introduced: Finding[];
  persisting: Finding[];
}

function findingFingerprint(f: Finding): string {
  return `${f.file}::${f.ruleId ?? f.cwe ?? f.title}`;
}

export function compareAuditReports(
  baseline: AuditReport,
  current: AuditReport
): ScanComparison {
  const baseOpen = baseline.findings.filter((f) => f.status !== "dismissed");
  const currOpen = current.findings.filter((f) => f.status === "open");

  const baseMap = new Map<string, Finding>();
  for (const f of baseOpen) {
    baseMap.set(findingFingerprint(f), f);
  }

  const currMap = new Map<string, Finding>();
  for (const f of currOpen) {
    currMap.set(findingFingerprint(f), f);
  }

  const resolved: Finding[] = [];
  const persisting: Finding[] = [];
  const introduced: Finding[] = [];

  for (const [key, f] of baseMap.entries()) {
    if (currMap.has(key)) persisting.push(currMap.get(key)!);
    else resolved.push(f);
  }

  for (const [key, f] of currMap.entries()) {
    if (!baseMap.has(key)) introduced.push(f);
  }

  return {
    baselineName: baseline.projectName,
    baselineDate: baseline.timestamp,
    scoreDelta: current.scores.overall - baseline.scores.overall,
    gradeFrom: baseline.scores.grade,
    gradeTo: current.scores.grade,
    resolved,
    introduced,
    persisting,
  };
}
