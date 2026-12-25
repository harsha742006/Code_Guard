import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "CodeGuard AI — ZIP Code Review & Defensive Security Auditor",
  description:
    "Upload a project ZIP to uncover coding bugs, OWASP/CWE security vulnerabilities from an attacker mindset, and apply side-by-side corrected code fixes.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark h-full antialiased">
      <body className="min-h-full bg-[var(--bg-canvas)] text-[var(--text-primary)] font-sans flex flex-col">
        {children}
      </body>
    </html>
  );
}
