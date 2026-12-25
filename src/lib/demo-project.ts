import JSZip from "jszip";

/**
 * Generates an intentional, clearly educational sample mini-project ZIP
 * containing realistic bugs and OWASP-style weaknesses so users can test
 * CodeGuard AI immediately without uploading their own repo first.
 */
const DEMO_FILES: Record<string, string> = {
  "src/server.js": `const express = require("express");
const cors = require("cors");
const jwt = require("jsonwebtoken");
const { execSync } = require("child_process");

const app = express();
app.use(express.json());
app.use(cors());

// FIXME: Move this secret out before shipping to production
const JWT_SECRET = "super_secret_demo_signing_key_12345";

app.get("/api/users/:id", async (req, res) => {
  const userId = req.params.id;
  const query = "SELECT id, name, email FROM users WHERE id = " + userId;
  try {
    const rows = await global.db.query(query);
    res.json({ users: rows });
  } catch (err) {}
});

app.get("/api/profile", (req, res) => {
  const auth = req.headers.authorization || "";
  const token = auth.replace("Bearer ", "");
  const payload = jwt.decode(token);
  if (!payload || payload.role == "guest") {
    return res.status(403).json({ error: "Forbidden" });
  }
  res.json({ profile: payload });
});

app.post("/api/report/export", (req, res) => {
  const format = req.body.format || "csv";
  const output = execSync("echo Exporting format " + format).toString();
  res.json({ output });
});

app.listen(3001, () => console.log("Demo API running on 3001"));
`,
  "src/components/CommentCard.tsx": `import React from "react";

interface CommentCardProps {
  author: string;
  htmlBody: string;
  isAdmin?: boolean;
}

export function CommentCard({ author, htmlBody, isAdmin }: CommentCardProps) {
  return (
    <article className="comment-card">
      <header>
        <strong>{author}</strong>
        {isAdmin && <span>Admin</span>}
      </header>
      <div dangerouslySetInnerHTML={{ __html: htmlBody }} />
    </article>
  );
}
`,
  "scripts/worker.py": `import hashlib
import os
import yaml
import requests

DEBUG = True
API_KEY = "example_hardcoded_service_token_987654"

def load_job_config(raw_yaml: str):
    return yaml.load(raw_yaml)

def hash_password(raw_password: str) -> str:
    return hashlib.md5(raw_password.encode()).hexdigest()

def fetch_webhook(url: str):
    try:
        resp = requests.get(url, verify=False, timeout=10)
        return resp.json()
    except Exception:
        pass
`,
  "src/utils/tokens.ts": `export function createResetToken(): string {
  // TODO: Switch to CSPRNG before launch
  return Math.random().toString(36).slice(2) + Date.now().toString(36);
}

export async function fetchDashboard(endpoint: string) {
  const res = await fetch(endpoint);
  return res.json();
}
`,
  "README.md": `# Demo Shop API (Sample Project)

A small multi-language sample project bundled with **CodeGuard AI** so you can explore static rule detection, defensive security findings, and side-by-side code fixes in one click.
`,
};

export async function createDemoProjectFile(): Promise<File> {
  const zip = new JSZip();
  const root = zip.folder("demo-shop-api") ?? zip;
  for (const [path, content] of Object.entries(DEMO_FILES)) {
    root.file(path, content);
  }
  const blob = await zip.generateAsync({ type: "blob" });
  return new File([blob], "demo-shop-api.zip", { type: "application/zip" });
}
