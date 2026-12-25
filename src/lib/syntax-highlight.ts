export interface SyntaxToken {
  text: string;
  kind: "plain" | "keyword" | "string" | "comment" | "number";
}

const KEYWORDS = new Set([
  "const",
  "let",
  "var",
  "function",
  "return",
  "if",
  "else",
  "for",
  "while",
  "try",
  "catch",
  "finally",
  "throw",
  "async",
  "await",
  "import",
  "from",
  "export",
  "default",
  "class",
  "interface",
  "type",
  "new",
  "def",
  "elif",
  "except",
  "raise",
  "with",
  "as",
  "pass",
  "true",
  "false",
  "True",
  "False",
  "null",
  "None",
  "undefined",
  "SELECT",
  "INSERT",
  "UPDATE",
  "DELETE",
  "FROM",
  "WHERE",
  "func",
  "package",
  "pub",
  "fn",
  "impl",
]);

const TOKEN_REGEX =
  /(\/\/.*$|#.*$|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`|\b\d+(?:\.\d+)?\b|\b[A-Za-z_][A-Za-z0-9_]*\b)/gm;

export function highlightLine(line: string): SyntaxToken[] {
  if (!line) return [{ text: " ", kind: "plain" }];
  if (line.length > 400) return [{ text: line, kind: "plain" }];

  const tokens: SyntaxToken[] = [];
  let lastIndex = 0;

  TOKEN_REGEX.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = TOKEN_REGEX.exec(line)) !== null) {
    if (match.index > lastIndex) {
      tokens.push({
        text: line.slice(lastIndex, match.index),
        kind: "plain",
      });
    }

    const val = match[0];
    let kind: SyntaxToken["kind"] = "plain";
    if (val.startsWith("//") || val.startsWith("#")) {
      kind = "comment";
    } else if (
      val.startsWith('"') ||
      val.startsWith("'") ||
      val.startsWith("`")
    ) {
      kind = "string";
    } else if (/^\d/.test(val)) {
      kind = "number";
    } else if (KEYWORDS.has(val)) {
      kind = "keyword";
    }

    tokens.push({ text: val, kind });
    lastIndex = match.index + val.length;
  }

  if (lastIndex < line.length) {
    tokens.push({ text: line.slice(lastIndex), kind: "plain" });
  }

  return tokens.length > 0 ? tokens : [{ text: line, kind: "plain" }];
}

export function tokenClassName(kind: SyntaxToken["kind"]): string {
  switch (kind) {
    case "keyword":
      return "tok-keyword";
    case "string":
      return "tok-string";
    case "comment":
      return "tok-comment";
    case "number":
      return "tok-number";
    default:
      return "";
  }
}
