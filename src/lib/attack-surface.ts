import type { Finding, ProjectFile } from "@/types/audit";

export interface SurfaceNode {
  id: string;
  label: string;
  description: string;
  files: string[];
  criticalCount: number;
  highCount: number;
  totalFindings: number;
}

const SURFACE_CATEGORIES: {
  id: string;
  label: string;
  description: string;
  pathOrContent: RegExp;
}[] = [
  {
    id: "auth",
    label: "Authentication & Identity",
    description: "JWT, sessions, login flows, cookies, and access control",
    pathOrContent: /auth|login|session|jwt\.|cookie|oauth|rbac|password|token/i,
  },
  {
    id: "api",
    label: "API Routes & Handlers",
    description: "HTTP endpoints, controllers, redirects, and request inputs",
    pathOrContent: /app\.(?:get|post|put|delete|use)\(|req\.(?:params|query|body)|route\.ts|controller|handler/i,
  },
  {
    id: "database",
    label: "Database & Data Queries",
    description: "SQL queries, ORM calls, and persistent storage",
    pathOrContent: /SELECT\s+|INSERT\s+|UPDATE\s+|DELETE\s+|\.query\(|cursor\.execute|prisma|mongoose/i,
  },
  {
    id: "filesystem",
    label: "File I/O & Execution",
    description: "Disk access, shell commands, archives, and dynamic execution",
    pathOrContent: /fs\.|readFile|writeFile|execSync|child_process|subprocess|os\.system|yaml\.load|eval\(/i,
  },
  {
    id: "outbound",
    label: "Outbound HTTP & Webhooks",
    description: "External API calls, TLS settings, and SSRF boundaries",
    pathOrContent: /fetch\(|axios\.|requests\.|https?:\/\/|rejectUnauthorized|verify\s*=/i,
  },
  {
    id: "iac",
    label: "Infra, Containers & Secrets",
    description: "Dockerfiles, compose, IAM policies, env files, and dependencies",
    pathOrContent: /FROM\s+|privileged:|USER\s+root|package\.json|requirements\.txt|go\.mod|Cargo\.toml|\.env/i,
  },
];

export function analyzeAttackSurface(
  files: ProjectFile[],
  findings: Finding[]
): SurfaceNode[] {
  const openFindings = findings.filter((f) => f.status === "open");

  return SURFACE_CATEGORIES.map((cat) => {
    const matchedFiles = new Set<string>();
    for (const file of files) {
      if (cat.pathOrContent.test(file.path) || cat.pathOrContent.test(file.content)) {
        matchedFiles.add(file.path);
      }
    }

    let criticalCount = 0;
    let highCount = 0;
    let totalFindings = 0;

    for (const f of openFindings) {
      if (matchedFiles.has(f.file)) {
        totalFindings++;
        if (f.severity === "critical") criticalCount++;
        if (f.severity === "high") highCount++;
      }
    }

    return {
      id: cat.id,
      label: cat.label,
      description: cat.description,
      files: Array.from(matchedFiles).sort(),
      criticalCount,
      highCount,
      totalFindings,
    };
  }).filter((node) => node.files.length > 0);
}
