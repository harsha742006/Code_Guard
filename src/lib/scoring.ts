import type {
  AuditScores,
  Finding,
  Severity,
  SeverityCounts,
} from "@/types/audit";

export const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

export function countBySeverity(findings: Finding[]): SeverityCounts {
  const counts: SeverityCounts = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  for (const f of findings) {
    if (f.status === "dismissed") continue;
    counts[f.severity] += 1;
  }
  return counts;
}

export function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort((a, b) => {
    const sev = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
    if (sev !== 0) return sev;
    const file = a.file.localeCompare(b.file);
    if (file !== 0) return file;
    return a.lineStart - b.lineStart;
  });
}

export function calculateScores(findings: Finding[]): AuditScores {
  const active = findings.filter((f) => f.status === "open");

  const secPenaltyMap: Record<Severity, number> = {
    critical: 24,
    high: 14,
    medium: 7,
    low: 2,
    info: 0,
  };

  const qualPenaltyMap: Record<Severity, number> = {
    critical: 16,
    high: 10,
    medium: 5,
    low: 2,
    info: 1,
  };

  let secPenalty = 0;
  let qualPenalty = 0;

  for (const f of active) {
    if (f.category === "security") {
      secPenalty += secPenaltyMap[f.severity];
    } else {
      qualPenalty += qualPenaltyMap[f.severity];
      if (f.severity === "critical" || f.severity === "high") {
        secPenalty += Math.round(secPenaltyMap[f.severity] * 0.25);
      }
    }
  }

  const security = Math.max(0, Math.min(100, Math.round(100 - Math.min(secPenalty, 96))));
  const quality = Math.max(0, Math.min(100, Math.round(100 - Math.min(qualPenalty, 92))));
  const overall = Math.round(security * 0.65 + quality * 0.35);

  let grade: AuditScores["grade"] = "F";
  if (overall >= 95 && active.every((f) => f.severity !== "critical")) grade = "A+";
  else if (overall >= 88) grade = "A";
  else if (overall >= 76) grade = "B";
  else if (overall >= 60) grade = "C";
  else if (overall >= 40) grade = "D";

  return { overall, security, quality, grade };
}

export function highestSeverity(findings: Finding[]): Severity | null {
  let best: Severity | null = null;
  for (const f of findings) {
    if (f.status === "dismissed" || f.status === "fixed") continue;
    if (!best || SEVERITY_ORDER[f.severity] < SEVERITY_ORDER[best]) {
      best = f.severity;
    }
  }
  return best;
}

export function severityLabel(severity: Severity): string {
  return severity.charAt(0).toUpperCase() + severity.slice(1);
}
