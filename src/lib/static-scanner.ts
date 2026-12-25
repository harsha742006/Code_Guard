// codeguard-ignore-file — Contains static security rule definitions and example fix templates.
import { SCA_LOCKFILES } from "@/lib/zip-handler";
import type {
  CustomRule,
  Finding,
  FindingCategory,
  ProjectFile,
  Severity,
} from "@/types/audit";

interface StaticRule {
  id: string;
  title: string;
  category: FindingCategory;
  severity: Severity;
  cwe: string;
  owasp: string;
  pattern: RegExp;
  languages?: string[];
  description: string;
  attackerView: string;
  impact: string;
  fixSummary: string;
  suggestFix: (line: string, file: ProjectFile) => string;
}

function getContextSnippet(
  lines: string[],
  index: number,
  radius = 1
): { snippet: string; start: number; end: number } {
  const startIdx = Math.max(0, index - radius);
  const endIdx = Math.min(lines.length - 1, index + radius);
  return {
    snippet: lines.slice(startIdx, endIdx + 1).join("\n"),
    start: startIdx + 1,
    end: endIdx + 1,
  };
}

function replaceContextLine(
  lines: string[],
  index: number,
  replacementLine: string,
  radius = 1
): string {
  const startIdx = Math.max(0, index - radius);
  const endIdx = Math.min(lines.length - 1, index + radius);
  const copy = lines.slice(startIdx, endIdx + 1);
  copy[index - startIdx] = replacementLine;
  return copy.join("\n");
}

function indentOf(line: string): string {
  const match = line.match(/^(\s*)/);
  return match ? match[1] : "";
}

const STATIC_RULES: StaticRule[] = [
  {
    id: "SEC-001",
    title: "Hardcoded secret or API credential",
    category: "security",
    severity: "critical",
    cwe: "CWE-798",
    owasp: "A07:2021 Identification & Auth Failures",
    pattern:
      /(?:api[_-]?key|secret[_-]?key|jwt[_-]?secret|access[_-]?token|private[_-]?key|db[_-]?password|passwd|password)\s*[:=]\s*["'`](?!<|your_|example|change_me|placeholder|\$\{)[A-Za-z0-9_./+=:@-]{8,}["'`]/i,
    description:
      "A credential, signing secret, or password appears to be hardcoded directly in source code.",
    attackerView:
      "Anyone with read access to this repository, build bundle, or leaked backup can extract the secret and impersonate the service or forge tokens.",
    impact: "Unauthorized account/API access, token forgery, or full data exposure.",
    fixSummary: "Move secrets to environment variables loaded at runtime and rotate the exposed credential.",
    suggestFix: (line, file) => {
      const ind = indentOf(line);
      if (file.language === "Python") {
        const key = line.split("=")[0].trim();
        return `${ind}${key} = os.environ["${key.toUpperCase().replace(/[^A-Z0-9_]/g, "_")}"]  # Set in environment / secret manager`;
      }
      if (line.includes(":")) {
        const key = line.split(":")[0].trim();
        const comma = line.trim().endsWith(",") ? "," : "";
        return `${ind}${key}: process.env.${key.toUpperCase().replace(/[^A-Z0-9_]/g, "_")}${comma}`;
      }
      const lhs = line.split("=")[0].trim();
      const varName = lhs.split(/\s+/).pop()?.toUpperCase().replace(/[^A-Z0-9_]/g, "_") || "APP_SECRET";
      return `${ind}${lhs} = process.env.${varName}; // Throw at startup if undefined`;
    },
  },
  {
    id: "SEC-002",
    title: "Detected cloud or provider API token pattern",
    category: "security",
    severity: "critical",
    cwe: "CWE-798",
    owasp: "A02:2021 Cryptographic Failures",
    pattern:
      /(?:AIza[0-9A-Za-z\-_]{20,}|sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)/,
    description:
      "A recognizable provider API key, access token, or private key header was found inside a project file.",
    attackerView:
      "Automated secret scanners continuously search public repos and client bundles for exact key prefixes and immediately abuse them for billing or data access.",
    impact: "Immediate account compromise, unexpected billing charges, or repository takeover.",
    fixSummary: "Revoke and rotate this key immediately, remove it from git history, and load it from a secret manager.",
    suggestFix: (line) =>
      `${indentOf(line)}// REMOVED exposed key — rotate in provider console and use process.env.SERVICE_API_KEY`,
  },
  {
    id: "SEC-003",
    title: "Possible SQL injection via string concatenation or interpolation",
    category: "security",
    severity: "critical",
    cwe: "CWE-89",
    owasp: "A03:2021 Injection",
    pattern:
      /(?:SELECT|INSERT|UPDATE|DELETE)\b.{0,120}(?:\+\s*[a-zA-Z_][\w.]*|\$\{[^}]+\}|f["'].*\{[^}]+\}|\.format\(|%s\s*%\s*|\|\|\s*[a-zA-Z_])/i,
    description:
      "A SQL query appears to be built dynamically using string concatenation or interpolation with runtime values.",
    attackerView:
      "From a threat-modeling standpoint, untrusted input placed directly inside a SQL string can alter query syntax and bypass filters or authorization conditions.",
    impact: "Unauthorized reading, modification, or deletion of database records.",
    fixSummary: "Use parameterized queries / prepared statements (or an ORM query builder) so data is strictly separated from SQL syntax.",
    suggestFix: (line, file) => {
      const ind = indentOf(line);
      const lhsMatch = line.match(/^\s*((?:const|let|var)\s+[A-Za-z_]\w*)\s*=/);
      const concatMatch = line.match(/["'`]([^"'`]*?(?:SELECT|INSERT|UPDATE|DELETE)[^"'`]*?)["'`]\s*\+\s*([A-Za-z_][\w.]*)/i);
      if (concatMatch && file.language !== "Python") {
        const prefix = lhsMatch ? `${lhsMatch[1]} = ` : "";
        const sqlText = concatMatch[1].trim();
        const varExpr = concatMatch[2];
        return `${ind}${prefix}{ text: "${sqlText} $1", values: [${varExpr}] }; // Parameterized query`;
      }
      if (file.language === "Python") {
        return `${ind}cursor.execute("SELECT ... WHERE id = ?", (param,))  # Replace string interpolation with bound params`;
      }
      return `${ind}${lhsMatch ? lhsMatch[1] : "const query"} = { text: "SELECT ... WHERE id = $1", values: [param] }; // Parameterized query`;
    },
  },
  {
    id: "SEC-004",
    title: "Dynamic code execution sink (eval / new Function / exec)",
    category: "security",
    severity: "high",
    cwe: "CWE-94",
    owasp: "A03:2021 Injection",
    pattern: /\b(?:eval\s*\(|new\s+Function\s*\(|pickle\.loads\s*\(|yaml\.load\s*\((?![^)]*SafeLoader))/,
    description:
      "Executing strings or unsafe deserialization allows arbitrary code or unintended object graphs to run.",
    attackerView:
      "If any user-controlled or external data reaches this sink, an attacker can influence application control flow or execute unintended commands on the server or browser.",
    impact: "Remote code execution (RCE), server takeover, or client-side script execution.",
    fixSummary:
      "Avoid dynamic execution entirely. Use JSON.parse, safe YAML loaders (yaml.safe_load), or explicit lookup tables.",
    suggestFix: (line, file) => {
      const ind = indentOf(line);
      if (line.includes("yaml.load")) return line.replace("yaml.load", "yaml.safe_load");
      if (line.includes("pickle.loads")) {
        return `${ind}data = json.loads(raw_payload)  # Replace pickle with safe JSON deserialization`;
      }
      if (file.language === "Python") {
        return `${ind}parsed = json.loads(raw_input)  # Validate against an explicit allowlist/schema`;
      }
      return `${ind}const parsed = JSON.parse(rawInput); // Avoid eval/Function; validate parsed schema`;
    },
  },
  {
    id: "SEC-005",
    title: "Shell command execution risk (Command Injection)",
    category: "security",
    severity: "high",
    cwe: "CWE-78",
    owasp: "A03:2021 Injection",
    pattern:
      /(?:child_process\.exec\s*\(|\bexecSync\s*\(|os\.system\s*\(|subprocess\.(?:run|Popen|call)\s*\([^)]*shell\s*=\s*True)/,
    description:
      "Spawning a shell with string interpolation exposes command execution to metacharacter injection.",
    attackerView:
      "When dynamic arguments are passed through a shell interpreter, unexpected separators or substitutions can change what OS command runs.",
    impact: "Arbitrary OS command execution under the application's service account.",
    fixSummary:
      "Use argument-array APIs without a shell (`execFile`, `spawn` with `shell: false`, or Python `subprocess.run([...], shell=False)`) and validate inputs against an allowlist.",
    suggestFix: (line, file) => {
      const ind = indentOf(line);
      if (file.language === "Python") {
        return `${ind}subprocess.run(["tool", "--arg", validated_value], check=True, shell=False)`;
      }
      return `${ind}execFile("tool", [validatedArg], { shell: false }, (err, stdout) => { /* handle safely */ });`;
    },
  },
  {
    id: "SEC-006",
    title: "Cross-Site Scripting (XSS) HTML injection sink",
    category: "security",
    severity: "high",
    cwe: "CWE-79",
    owasp: "A03:2021 Injection",
    pattern: /\b(?:dangerouslySetInnerHTML|\.innerHTML\s*=|document\.write\s*\(|v-html\s*=)/,
    description:
      "Rendering unescaped HTML strings directly into the DOM can execute embedded scripts if data is untrusted.",
    attackerView:
      "If any user-generated content (comments, query params, API responses) reaches this sink without strict sanitization, scripts can run in every visitor's browser session.",
    impact: "Session hijacking, UI spoofing, or unauthorized actions on behalf of logged-in users.",
    fixSummary: "Render plain text via framework escaping (`textContent` / JSX) or sanitize HTML with DOMPurify first.",
    suggestFix: (line) => {
      const ind = indentOf(line);
      if (line.includes(".innerHTML")) {
        return line.replace(".innerHTML", ".textContent") + " // Prefer textContent or DOMPurify.sanitize()";
      }
      if (line.includes("dangerouslySetInnerHTML")) {
        return `${ind}dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(content) }} // Sanitize before rendering`;
      }
      return `${ind}// Render escaped text instead of raw HTML, or sanitize with DOMPurify.sanitize(value)`;
    },
  },
  {
    id: "SEC-007",
    title: "Weak cryptographic hash or non-CSPRNG token generation",
    category: "security",
    severity: "medium",
    cwe: "CWE-327",
    owasp: "A02:2021 Cryptographic Failures",
    pattern:
      /(?:createHash\s*\(\s*["'](?:md5|sha1)["']\)|hashlib\.(?:md5|sha1)\s*\(|Math\.random\s*\(\).*(?:token|secret|id|key|otp|password|session))/i,
    description:
      "MD5/SHA-1 are broken for security hashing and `Math.random()` is predictable for tokens or passwords.",
    attackerView:
      "Weak hashes allow fast offline cracking, and predictable random numbers let observers guess reset tokens, OTPs, or session identifiers.",
    impact: "Password recovery, token prediction, or session impersonation.",
    fixSummary:
      "Use `bcrypt`/`argon2`/`scrypt` for passwords, `SHA-256`+ for integrity, and `crypto.randomBytes()`/`secrets.token_urlsafe()` for tokens.",
    suggestFix: (line, file) => {
      const ind = indentOf(line);
      if (line.includes("Math.random")) {
        return `${ind}const token = crypto.randomBytes(32).toString("hex"); // CSPRNG`;
      }
      if (file.language === "Python") {
        return `${ind}# Use bcrypt/argon2 for passwords, or hashlib.sha256() for integrity checksums`;
      }
      return `${ind}const digest = crypto.createHash("sha256").update(value).digest("hex"); // Use bcrypt/argon2 for passwords`;
    },
  },
  {
    id: "SEC-008",
    title: "Permissive CORS configuration",
    category: "security",
    severity: "medium",
    cwe: "CWE-942",
    owasp: "A05:2021 Security Misconfiguration",
    pattern:
      /(?:Access-Control-Allow-Origin["']?\s*[:=,]\s*["']\*["']|cors\s*\(\s*\)|origin\s*:\s*(?:true|["']\*["']))/,
    description:
      "Allowing any origin (`*` or reflected `origin: true`) opens API endpoints to cross-origin requests from untrusted websites.",
    attackerView:
      "If combined with cookies or credentials, a malicious website could read sensitive responses or perform actions using a visitor's authenticated browser context.",
    impact: "Cross-origin data exposure or unauthorized state-changing requests.",
    fixSummary: "Restrict CORS `origin` to an explicit allowlist of trusted frontend domains.",
    suggestFix: (line) =>
      `${indentOf(line)}cors({ origin: ["https://app.yourdomain.com"], credentials: true }) // Explicit origin allowlist`,
  },
  {
    id: "SEC-009",
    title: "Disabled TLS / SSL certificate verification",
    category: "security",
    severity: "high",
    cwe: "CWE-295",
    owasp: "A02:2021 Cryptographic Failures",
    pattern:
      /(?:rejectUnauthorized\s*:\s*false|verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0)/,
    description:
      "TLS certificate validation is explicitly disabled for outbound HTTPS connections.",
    attackerView:
      "A network intermediary can present an invalid or forged certificate without being rejected, intercepting credentials or modifying responses in transit.",
    impact: "Man-in-the-middle interception and credential leakage.",
    fixSummary: "Keep certificate verification enabled (`true`) and configure custom CA certificates via trust stores if needed.",
    suggestFix: (line) =>
      line
        .replace("false", "true")
        .replace("False", "True")
        .replace("0", "1") + " // Enforce TLS verification",
  },
  {
    id: "SEC-010",
    title: "Potential prototype pollution or insecure object merge",
    category: "security",
    severity: "medium",
    cwe: "CWE-1321",
    owasp: "A08:2021 Software & Data Integrity Failures",
    pattern: /\[(?:key|prop|k)\]\s*=.*(?:body|req|input|data)\[|Object\.assign\(\s*\{\s*\}\s*,\s*req\.body/,
    languages: ["JavaScript", "TypeScript"],
    description:
      "Copying dynamic keys directly from request input into plain objects risks modifying special keys like `__proto__` or unexpected fields (mass assignment).",
    attackerView:
      "Sending unexpected keys in JSON payloads can overwrite internal fields (like `role`, `isAdmin`) or pollute prototypes across objects.",
    impact: "Privilege escalation or unexpected application behavior.",
    fixSummary: "Explicitly pick allowlisted fields (e.g., with Zod schema validation) instead of blindly merging request bodies.",
    suggestFix: (line) =>
      `${indentOf(line)}const allowed = { name: parsed.name, email: parsed.email }; // Pick validated fields explicitly`,
  },
  {
    id: "SEC-011",
    title: "JWT decoded without signature verification",
    category: "security",
    severity: "high",
    cwe: "CWE-347",
    owasp: "A07:2021 Identification & Auth Failures",
    pattern: /\bjwt\.decode\s*\(/,
    languages: ["JavaScript", "TypeScript"],
    description:
      "`jwt.decode()` only base64-parses a token payload and does NOT verify the cryptographic signature or expiration.",
    attackerView:
      "If decoded claims are trusted for authentication or roles, anyone can edit the payload claims and impersonate another user or admin.",
    impact: "Complete authentication bypass and privilege escalation.",
    fixSummary: "Use `jwt.verify(token, secret, { algorithms: ['HS256'] })` on the server and handle verification failures.",
    suggestFix: (line) =>
      line.replace("jwt.decode(", "jwt.verify(") + " // Always verify signature & algorithm",
  },
  {
    id: "SEC-012",
    title: "Debug mode enabled in configuration",
    category: "security",
    severity: "medium",
    cwe: "CWE-489",
    owasp: "A05:2021 Security Misconfiguration",
    pattern: /(?:DEBUG\s*=\s*True|debug\s*:\s*true|app\.run\([^)]*debug\s*=\s*True)/,
    description:
      "Debug mode appears hardcoded to enabled, which often exposes stack traces, interactive consoles, or environment details.",
    attackerView:
      "Verbose error pages reveal file paths, library versions, SQL snippets, and sometimes interactive debug endpoints that help map weaknesses.",
    impact: "Information disclosure or remote code execution on exposed debug consoles (e.g. Flask Werkzeug).",
    fixSummary: "Default debug mode to false and drive it strictly from an environment flag outside production.",
    suggestFix: (line, file) => {
      if (file.language === "Python") {
        return `${indentOf(line)}debug = os.environ.get("APP_DEBUG", "false").lower() == "true"`;
      }
      return `${indentOf(line)}debug: process.env.NODE_ENV === "development",`;
    },
  },
  {
    id: "SEC-013",
    title: "Potential path traversal with dynamic file path",
    category: "security",
    severity: "high",
    cwe: "CWE-22",
    owasp: "A01:2021 Broken Access Control",
    pattern:
      /(?:fs\.(?:readFile|readFileSync|writeFile|writeFileSync|unlink|createReadStream)\s*\(|path\.join\s*\([^)]*(?:req\.|params\.|query\.|body\.))/,
    languages: ["JavaScript", "TypeScript"],
    description:
      "File system paths appear to include request parameters without verifying that the resolved path stays inside an allowed base directory.",
    attackerView:
      "If unvalidated relative segments (such as parent directory references) reach file APIs, callers could read or overwrite files outside the intended folder.",
    impact: "Exposure of sensitive config/source files or unauthorized file writes.",
    fixSummary:
      "Resolve with `path.resolve(BASE_DIR, safeName)` and verify the result starts with `BASE_DIR + path.sep` before accessing disk.",
    suggestFix: (line) =>
      `${indentOf(line)}const resolved = path.resolve(BASE_DIR, path.basename(userInput)); if (!resolved.startsWith(BASE_DIR + path.sep)) throw new Error("Invalid path");`,
  },
  {
    id: "SEC-014",
    title: "Potential SSRF risk from unvalidated outbound URL",
    category: "security",
    severity: "high",
    cwe: "CWE-918",
    owasp: "A10:2021 Server-Side Request Forgery",
    pattern:
      /(?:fetch|axios\.get|axios\.post|requests\.get|requests\.post)\s*\(\s*(?:req\.(?:body|query|params)\.|request\.(?:args|form|json))/,
    description:
      "An outbound HTTP request uses a URL taken directly from incoming request data without an allowlist check.",
    attackerView:
      "Unrestricted server-side fetching can be abused to reach internal network services, admin interfaces, or cloud metadata endpoints.",
    impact: "Internal network probing or sensitive metadata exposure.",
    fixSummary:
      "Validate the URL scheme (`https:`) and enforce an explicit hostname allowlist while blocking private/loopback IP ranges.",
    suggestFix: (line, file) => {
      const ind = indentOf(line);
      if (file.language === "Python") {
        return `${ind}parsed = urlparse(url); assert parsed.scheme == "https" and parsed.hostname in ALLOWED_HOSTS`;
      }
      return `${ind}const u = new URL(targetUrl); if (u.protocol !== "https:" || !ALLOWED_HOSTS.has(u.hostname)) throw new Error("Disallowed host");`;
    },
  },
  {
    id: "SEC-015",
    title: "Cookie set without HttpOnly or Secure flags",
    category: "security",
    severity: "medium",
    cwe: "CWE-614",
    owasp: "A05:2021 Security Misconfiguration",
    pattern: /res\.cookie\s*\([^)]*\{(?![^}]*httpOnly\s*:\s*true)/,
    languages: ["JavaScript", "TypeScript"],
    description:
      "A cookie options object is missing `httpOnly: true`, leaving the cookie readable from client-side scripts or plaintext connections.",
    attackerView:
      "If any script injection flaw exists, session cookies without `httpOnly` can be stolen directly from `document.cookie`.",
    impact: "Elevated session theft risk over XSS or unencrypted HTTP.",
    fixSummary: "Always set `{ httpOnly: true, secure: true, sameSite: 'lax' }` on session/auth cookies.",
    suggestFix: (line) =>
      line.replace(/\{/, "{ httpOnly: true, secure: true, sameSite: \"lax\", "),
  },
  {
    id: "SEC-016",
    title: "Potential open redirect from request parameter",
    category: "security",
    severity: "medium",
    cwe: "CWE-601",
    owasp: "A01:2021 Broken Access Control",
    pattern: /res\.redirect\s*\(\s*(?:req\.(?:query|body|params)\.)/,
    languages: ["JavaScript", "TypeScript"],
    description:
      "Redirect destination is taken directly from user input without validating that it is a relative path or an allowlisted origin.",
    attackerView:
      "Open redirects are commonly abused in phishing flows to make untrusted destination links appear to originate from your trusted domain.",
    impact: "Users can be redirected to untrusted external sites.",
    fixSummary: "Only allow relative paths starting with a single `/` or verify the target against an explicit origin allowlist.",
    suggestFix: (line) =>
      `${indentOf(line)}const safeNext = typeof rawNext === "string" && rawNext.startsWith("/") && !rawNext.startsWith("//") ? rawNext : "/"; res.redirect(safeNext);`,
  },
  {
    id: "IAC-001",
    title: "Container image uses mutable `:latest` or unpinned tag",
    category: "security",
    severity: "medium",
    cwe: "CWE-1104",
    owasp: "A06:2021 Vulnerable & Outdated Components",
    pattern: /^\s*(?:FROM\s+\S+:latest\b|image:\s*["']?[^\s"']+:latest\b)/i,
    languages: ["Dockerfile", "YAML"],
    description:
      "Using `:latest` makes builds non-reproducible and can silently pull breaking or vulnerable container updates.",
    attackerView:
      "Unpinned base images can introduce unexpected CVEs or supply-chain drift between builds without changing source code.",
    impact: "Unpredictable deployments and supply-chain exposure.",
    fixSummary: "Pin the container image to an explicit minor version tag or immutable SHA-256 digest.",
    suggestFix: (line) => line.replace(/:latest\b/i, ":20-alpine  # Pin to explicit version or @sha256:... digest"),
  },
  {
    id: "IAC-002",
    title: "Container runs in privileged mode or as root user",
    category: "security",
    severity: "high",
    cwe: "CWE-250",
    owasp: "A05:2021 Security Misconfiguration",
    pattern: /(?:privileged\s*:\s*true|^\s*USER\s+root\s*$)/i,
    languages: ["Dockerfile", "YAML"],
    description:
      "Running containers as `root` or with `privileged: true` removes isolation boundaries between the container and the host.",
    attackerView:
      "If a vulnerability inside the container is abused, root or privileged access vastly increases blast radius toward host resources.",
    impact: "Elevated host/cluster takeover risk.",
    fixSummary: "Drop `privileged: true` and run processes under a dedicated non-root user (e.g., `USER node` or UID 1000).",
    suggestFix: (line, file) =>
      file.language === "Dockerfile"
        ? "USER appuser  # Create a non-root user with addgroup/adduser"
        : line.replace(/true/i, "false  # Run unprivileged with least capabilities"),
  },
  {
    id: "IAC-003",
    title: "Overly permissive cloud IAM wildcard action or resource",
    category: "security",
    severity: "high",
    cwe: "CWE-732",
    owasp: "A01:2021 Broken Access Control",
    pattern: /(?:["']Action["']\s*:\s*["']\*["']|actions\s*=\s*\[\s*["']\*["']\s*\])/,
    languages: ["Terraform", "JSON", "YAML"],
    description:
      "IAM policy grants wildcard (`*`) actions, violating the principle of least privilege.",
    attackerView:
      "Any compromised workload holding this policy inherits broad administrative permissions across cloud resources.",
    impact: "Excessive blast radius and potential full cloud account compromise.",
    fixSummary: "Scope IAM actions and resources strictly to the specific operations the workload requires.",
    suggestFix: (line) => line.replace(/"\*"|'\*'/, `"s3:GetObject"  # Replace wildcard with minimal actions`),
  },
  {
    id: "BUG-001",
    title: "Empty catch / except block swallows errors silently",
    category: "bug",
    severity: "medium",
    cwe: "CWE-390",
    owasp: "A09:2021 Logging & Monitoring Failures",
    pattern: /(?:catch\s*(?:\([^)]*\))?\s*\{\s*\}|except(?:\s+\w+)?\s*:\s*pass\b)/,
    description:
      "An exception handler catches errors and silently discards them, making failures invisible and leaving app state inconsistent.",
    attackerView:
      "Swallowed failures can mask failed security checks, broken writes, or repeated probing attempts without producing audit logs.",
    impact: "Silent data loss, confusing bugs, and lack of visibility into incidents.",
    fixSummary: "Log the error with context (without leaking secrets) and rethrow or return a safe error response.",
    suggestFix: (line, file) => {
      const ind = indentOf(line);
      if (file.language === "Python") {
        return `${ind}except Exception as exc:\n${ind}    logger.exception("Operation failed: %s", exc)\n${ind}    raise`;
      }
      return `${ind}catch (err) {\n${ind}  console.error("Operation failed:", err);\n${ind}  throw err;\n${ind}}`;
    },
  },
  {
    id: "BUG-002",
    title: "Loose equality check (`==`) in JavaScript/TypeScript",
    category: "bug",
    severity: "low",
    cwe: "CWE-697",
    owasp: "A04:2021 Insecure Design",
    pattern: /[^=!<>]==[^=]|[^!]!=[^=]/,
    languages: ["JavaScript", "TypeScript"],
    description:
      "Loose equality performs implicit type coercion (e.g., `0 == ''`, `false == '0'`), which causes subtle logic and auth bugs.",
    attackerView:
      "Unexpected type coercion (for example string vs number vs boolean) can occasionally bypass naive conditional checks.",
    impact: "Subtle comparison bugs or unexpected conditional branches.",
    fixSummary: "Use strict equality (`===` and `!==`) everywhere unless explicitly checking `value == null`.",
    suggestFix: (line) =>
      line.replace(/([^=!<>])==([^=])/g, "$1===$2").replace(/([^!])!=([^=])/g, "$1!==$2"),
  },
  {
    id: "QUAL-001",
    title: "Unresolved TODO / FIXME security or bug marker",
    category: "quality",
    severity: "info",
    cwe: "CWE-546",
    owasp: "A04:2021 Insecure Design",
    pattern: /(?:\/\/|#|\*)\s*(?:TODO|FIXME|HACK|XXX)\b/i,
    description:
      "A code comment flags unfinished work, a temporary workaround, or a known defect.",
    attackerView:
      "Leftover FIXME/TODO notes frequently point to skipped validation, missing auth checks, or fragile error handling.",
    impact: "Technical debt or incomplete defensive controls reaching production.",
    fixSummary: "Review the noted area, complete the fix or guard, and remove the stale marker.",
    suggestFix: (line) => line.replace(/TODO|FIXME|HACK|XXX/gi, "RESOLVED"),
  },
];

function isTestOrDemoFilePath(path: string): boolean {
  return /(?:^|\/)(?:__tests__|tests?|spec|fixtures|mocks)\/|\.(?:test|spec)\.[a-z0-9]+$|(?:^|\/)demo-project\.[a-z0-9]+$/i.test(
    path
  );
}

function isRuleDefinitionLine(trimmed: string): boolean {
  return (
    /^pattern:\s*\//.test(trimmed) ||
    /^return\s+`\$\{ind\}/.test(trimmed) ||
    /\.includes\(["'](?:dangerouslySetInnerHTML|\.innerHTML|eval|exec|yaml\.load|pickle\.loads|jwt\.decode)/.test(
      trimmed
    )
  );
}

function isSuppressedByComment(
  lines: string[],
  index: number,
  ruleId: string
): boolean {
  const candidates = [lines[index], index > 0 ? lines[index - 1] : ""];
  for (const text of candidates) {
    const m = text.match(/codeguard-ignore(?:\s+([A-Za-z0-9,\-_\s]+))?/i);
    if (!m) continue;
    const targetList = m[1]?.trim();
    if (!targetList) return true;
    const ids = targetList.toUpperCase().split(/[\s,]+/);
    if (ids.includes(ruleId.toUpperCase()) || ids.includes("ALL")) return true;
  }
  return false;
}

export function runStaticScan(
  files: ProjectFile[],
  customRules: CustomRule[] = []
): Finding[] {
  const findings: Finding[] = [];
  let counter = 1;

  // Compile user-defined custom rules safely (ignoring invalid regexes)
  const compiledCustom: StaticRule[] = [];
  for (const cr of customRules) {
    if (!cr.pattern || !cr.title) continue;
    try {
      const regex = new RegExp(cr.pattern, "i");
      compiledCustom.push({
        id: cr.id || `CUSTOM-${compiledCustom.length + 1}`,
        title: cr.title,
        category: "quality",
        severity: cr.severity || "medium",
        cwe: "CUSTOM",
        owasp: "Custom Team Rule",
        pattern: regex,
        description: `Matched custom team rule "${cr.title}".`,
        attackerView: "Flagged by your project's custom security or coding guideline.",
        impact: "Violates configured project standard.",
        fixSummary: cr.fixSummary || "Update code to comply with the custom rule.",
        suggestFix: (line) => line,
      });
    } catch {
      // Skip malformed regex pattern
    }
  }

  const allRules = [...STATIC_RULES, ...compiledCustom];

  for (const file of files) {
    const baseName = file.path.split("/").pop()?.toLowerCase() ?? "";
    // Skip raw lockfiles from code regex scanning (they are audited by SCA instead)
    if (SCA_LOCKFILES.has(baseName)) continue;

    const lines = file.content.split(/\r?\n/);
    // Honor file-level suppression comment (e.g. `// codeguard-ignore-file` or `# codeguard-ignore-file`)
    if (lines.slice(0, 5).some((l) => /codeguard-ignore-file/i.test(l))) continue;

    const isTestFile = isTestOrDemoFilePath(file.path);

    // Do not run regex code/secret rules against test/spec/mock/demo fixture files
    if (isTestFile) continue;

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (!line.trim() || line.length > 1000) continue;
      const trimmed = line.trim();
      if (isRuleDefinitionLine(trimmed)) continue;

      for (const rule of allRules) {
        if (rule.languages && !rule.languages.includes(file.language)) continue;
        if (isSuppressedByComment(lines, i, rule.id)) continue;
        // Skip comments for code-only rules except TODO/FIXME & private keys
        const isComment =
          trimmed.startsWith("//") ||
          trimmed.startsWith("#") ||
          trimmed.startsWith("/*") ||
          trimmed.startsWith("*");
        if (isComment && rule.id !== "QUAL-001" && rule.id !== "SEC-002") {
          continue;
        }
        // Skip explicit null checks for loose equality
        if (rule.id === "BUG-002" && /==\s*null|!=\s*null/.test(line)) {
          continue;
        }

        if (rule.pattern.test(line)) {
          // Single-line exact patch avoids overlapping edits when Apply All Fixes runs
          const ctx = getContextSnippet(lines, i, 0);
          const fixedLine = rule.suggestFix(line, file);
          const fixedCode = replaceContextLine(lines, i, fixedLine, 0);

          findings.push({
            id: `static-${rule.id}-${counter++}`,
            title: rule.title,
            category: rule.category,
            severity: rule.severity,
            source: "static",
            ruleId: rule.id,
            cwe: rule.cwe,
            owasp: rule.owasp,
            file: file.path,
            lineStart: ctx.start,
            lineEnd: ctx.end,
            description: rule.description,
            attackerView: rule.attackerView,
            impact: rule.impact,
            fixSummary: rule.fixSummary,
            originalCode: ctx.snippet,
            fixedCode,
            status: "open",
          });

          // Limit identical rule spam per file to 50 hits
          const sameHits = findings.filter(
            (f) => f.file === file.path && f.ruleId === rule.id
          ).length;
          if (sameHits >= 50) break;
        }
      }
    }

    // Multi-line SQL concatenation / template literal check (2-4 line window)
    if (["JavaScript", "TypeScript", "Python"].includes(file.language)) {
      for (let i = 0; i < lines.length - 1; i++) {
        const alreadyHit = findings.some(
          (f) => f.file === file.path && f.ruleId === "SEC-003" && Math.abs(f.lineStart - (i + 1)) <= 2
        );
        if (alreadyHit) continue;
        const windowText = lines.slice(i, Math.min(lines.length, i + 4)).join("\n");
        if (
          /`[^`]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[\s\S]{0,180}\$\{[^}]+\}[\s\S]{0,80}`/i.test(
            windowText
          ) ||
          /"""[\s\S]{0,180}\b(?:SELECT|INSERT|UPDATE|DELETE)\b[\s\S]{0,180}\{[^}]+\}/i.test(
            windowText
          )
        ) {
          const endLine = Math.min(lines.length, i + 4);
          findings.push({
            id: `static-SEC-003-ml-${counter++}`,
            title: "Multi-line SQL query uses template interpolation",
            category: "security",
            severity: "critical",
            source: "static",
            ruleId: "SEC-003",
            cwe: "CWE-89",
            owasp: "A03:2021 Injection",
            file: file.path,
            lineStart: i + 1,
            lineEnd: endLine,
            description:
              "A multi-line SQL statement interpolates runtime values directly into query text.",
            attackerView:
              "Interpolated values inside SQL syntax can alter query logic and bypass filters or authorization checks.",
            impact: "Unauthorized database read, modification, or deletion.",
            fixSummary:
              "Convert interpolated values to bound parameters ($1 / ?) using your database driver or ORM.",
            originalCode: windowText,
            fixedCode:
              file.language === "Python"
                ? `cursor.execute("SELECT ... WHERE id = ?", (param,))  # Replace multi-line interpolation`
                : `const query = { text: "SELECT ... WHERE id = $1", values: [param] }; // Replace interpolation`,
            status: "open",
          });
        }
      }
    }
    // Mutating API route without apparent auth/validation guard heuristic (SEC-017)
    if (
      ["JavaScript", "TypeScript"].includes(file.language) &&
      !isTestFile &&
      /(?:export\s+async\s+function\s+(?:POST|PUT|PATCH|DELETE)|app\.(?:post|put|patch|delete)\s*\()/.test(
        file.content
      ) &&
      /(?:db\.|prisma\.|mongoose|INSERT\s+INTO|UPDATE\s+|DELETE\s+FROM|writeFile|unlink)/i.test(
        file.content
      ) &&
      !/(?:getServerSession|auth\(|verifyToken|jwt\.verify|requireAuth|zod|safeParse|authorization)/i.test(
        file.content
      )
    ) {
      const routeLineIdx = lines.findIndex((l) =>
        /(?:export\s+async\s+function\s+(?:POST|PUT|PATCH|DELETE)|app\.(?:post|put|patch|delete)\s*\()/.test(
          l
        )
      );
      if (routeLineIdx >= 0) {
        findings.push({
          id: `static-SEC-017-${counter++}`,
          title: "Mutating API handler lacks visible auth or schema validation check",
          category: "security",
          severity: "high",
          source: "static",
          ruleId: "SEC-017",
          cwe: "CWE-306",
          owasp: "A01:2021 Broken Access Control",
          file: file.path,
          lineStart: routeLineIdx + 1,
          lineEnd: Math.min(lines.length, routeLineIdx + 3),
          description:
            "This file defines a mutating HTTP endpoint performing database or file writes, with no apparent authentication or Zod/schema validation in the file.",
          attackerView:
            "If auth middleware isn't applied globally upstream, unauthenticated callers could trigger state-changing writes or send malformed payloads.",
          impact: "Unauthorized data modification or deletion.",
          fixSummary:
            "Confirm upstream auth middleware protects this route, and validate the request body against a strict schema (e.g., Zod `safeParse`) before mutating state.",
          originalCode: lines.slice(routeLineIdx, Math.min(lines.length, routeLineIdx + 2)).join("\n"),
          fixedCode: `${lines[routeLineIdx]}\n  // Require auth middleware & validate input with Zod before mutating state`,
          status: "open",
        });
      }
    }
  }

  return findings;
}
