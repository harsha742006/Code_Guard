<p align="center">
  <img src="docs/banner.jpg" alt="CodeGuard AI Banner" width="100%" />
</p>

<h1 align="center">CodeGuard AI</h1>

<p align="center">
  Upload a project ZIP, paste a unified git diff, or scan a GitHub repository to catch bugs, OWASP/CWE security risks, and vulnerable dependencies — with side-by-side suggested patches and exportable audit reports.
</p>

<p align="center">
  <img alt="Next.js" src="https://img.shields.io/badge/Next.js-16-000000?style=flat-square&logo=nextdotjs" />
  <img alt="TypeScript" src="https://img.shields.io/badge/TypeScript-5-3178C6?style=flat-square&logo=typescript&logoColor=white" />
  <img alt="Tailwind CSS" src="https://img.shields.io/badge/Tailwind-4-38BDF8?style=flat-square&logo=tailwindcss&logoColor=white" />
  <img alt="Tests" src="https://img.shields.io/badge/Tests-Vitest-6E9F18?style=flat-square&logo=vitest&logoColor=white" />
</p>

---

## How It Works

```mermaid
flowchart LR
    subgraph Input["Input Sources"]
        Z["Project ZIP<br/>(up to 100 MB)"]
        G["GitHub URL<br/>(public or private)"]
        D["PR Diff / .patch<br/>(or snippet)"]
    end

    subgraph Guard["Safety & Filtering"]
        S["Zip-slip & zip-bomb guard<br/>Language detection"]
        R["Secret & entropy redaction<br/>([REDACTED_SECRET])"]
    end

    subgraph Engines["Audit Engines"]
        ST["Layer 1: Static Rules<br/>(OWASP, CWE, IaC, Custom)"]
        AST["Local AST Bridge<br/>(Semgrep / Bandit)"]
        SCA["Dependency SCA<br/>(OSV.dev lockfiles)"]
        AI["Layer 2: Chunked AI<br/>(Gemini / Ollama / OpenAI / Claude)"]
    end

    subgraph Studio["Review & Output"]
        UI["3-Pane IDE Studio<br/>Diff, Edit Patch, Undo, Q&A"]
        EX["Exports<br/>Patched ZIP · SARIF · PDF · CI YML"]
    end

    Input --> S
    S --> ST
    S --> AST
    S --> SCA
    S --> R --> AI
    ST --> UI
    AST --> UI
    SCA --> UI
    AI --> UI
    UI --> EX
```

## Key Features

| Capability | Details |
| :--- | :--- |
| **Multi-Source Input** | Drag-and-drop `.zip` (up to 100 MB compressed / 250 MB uncompressed / 1,000 source files), public or token-authenticated private GitHub URLs, or unified `git diff` / `.patch` review. |
| **Static Security & Bug Rules** | Built-in rules covering hardcoded secrets, SQL injection (single & multi-line), command/code injection, XSS, weak crypto, CORS, TLS verification, JWT decoding, path traversal, SSRF, insecure cookies, open redirects, missing route auth checks, and Dockerfile/IaC checks. |
| **Local AST Analyzer Bridge** | Auto-detects installed `semgrep` and `bandit` binaries and runs them safely in an isolated temporary directory when enabled. |
| **Dependency CVE Scanning (SCA)** | Checks direct and transitive packages against **OSV.dev** (up to 1,000 deduplicated packages). |
| **Multi-Provider AI Review** | Supports **Google Gemini**, **Ollama** (local/offline), **OpenAI**, and **Anthropic Claude** with progressive batch streaming, retry backoff, follow-up Q&A, and regression unit test generation. |
| **Secret Redaction** | Masks known token prefixes, private key blocks, credential assignments, `.env` values, and high-entropy quoted strings before outbound AI calls. |
| **3-Pane IDE Diff Studio** | Collapsible folder tree, syntax-highlighted Split/Unified/Fixed diffs, inline patch editor, bottom-up bulk patching, one-click **Undo**, **Verify Fixes**, attack-surface summary, and file walkthrough table. |
| **Exports & Portability** | Download **Patched ZIP** (with applied fixes + audit report), **Markdown**, **HTML**, **Print/PDF**, **SARIF 2.1.0**, **GitHub Actions CI (`.yml`)**, and **JSON** backups for IndexedDB scan history. |

## Supported Dependency Manifests & Lockfiles

- **JavaScript / TypeScript (npm):** `package.json`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`
- **Python (PyPI):** `requirements.txt`, `pyproject.toml`, `poetry.lock`
- **Go:** `go.mod`
- **Rust (crates.io):** `Cargo.toml`, `Cargo.lock`
- **Java / Kotlin (Maven):** `pom.xml`, `build.gradle`, `build.gradle.kts`
- **Ruby / PHP / .NET:** `Gemfile.lock`, `composer.lock`, `*.csproj`

## Quick Start

### Option 1: Local Development (Node.js 18+)

```bash
npm install
cp .env.example .env.local
# Optional: set GEMINI_API_KEY in .env.local (or configure a provider in the UI Settings)
npm run dev
```

Open `http://localhost:3000`. Static scanning and the bundled **Try Demo Project** work immediately with no API key.

### Option 2: Docker

```bash
docker compose up --build
```

Runs as a hardened non-root container (`USER nextjs`) on port `3000`.

### Option 3: Standalone CLI (CI/CD)

With CodeGuard AI running locally or in CI:

```bash
node cli/codeguard-scan.mjs ./path/to/project \
  --url http://127.0.0.1:3000 \
  --sarif report.sarif.json \
  --fail-on critical,high
```

## Configuration

- **In the UI:** Open **Settings** to pick your AI provider (Gemini, Ollama, OpenAI, or Claude), enter API keys in browser storage only, add optional private-repo GitHub tokens, configure custom regex rules, or paste team coding guidelines.
- **Via environment (optional):** Copy `.env.example` to `.env.local` and set `GEMINI_API_KEY`. Never commit `.env.local` or real credentials.
- **Inline suppressions:** Silence intentional exceptions with comments such as:
  ```js
  // codeguard-ignore SEC-011
  ```
  ```python
  # codeguard-ignore SEC-012
  ```

## Scripts

```bash
npm test       # Run Vitest unit tests
npm run lint   # Run ESLint
npm run build  # Production Next.js build
npm run start  # Start production server
```

## Security & Privacy

- All uploaded archives are processed in memory; source files are never persisted on disk by the web app.
- Optional local CLI scanners (`semgrep` / `bandit`) run with `shell: false` inside a temporary directory deleted immediately after each scan.
- User-entered API keys and GitHub tokens stay in browser `localStorage` and are forwarded per request only.
- Intended strictly for **defensive code auditing and remediation** on codebases you own or are authorized to review.
