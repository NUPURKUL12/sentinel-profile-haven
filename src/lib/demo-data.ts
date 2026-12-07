import type { Finding, ScanRecord, Severity } from "@/lib/sentinel-types";

export const demoScanId = "demo-scan-2418";

export const demoScans: ScanRecord[] = [
  {
    id: demoScanId,
    projectName: "payments-service",
    createdAt: "2026-12-06T15:24:00.000Z",
    status: "completed",
    kind: "repository",
    languages: ["Python", "JavaScript"],
    totalFiles: 148,
    totalFindings: 16,
    securityScore: 72,
    severityCounts: { critical: 2, high: 5, medium: 7, low: 2 },
    demo: true,
  },
  {
    id: "demo-scan-1967",
    projectName: "identity-gateway",
    createdAt: "2026-12-04T11:10:00.000Z",
    status: "completed",
    kind: "code",
    languages: ["Java"],
    totalFiles: 32,
    totalFindings: 6,
    securityScore: 86,
    severityCounts: { critical: 0, high: 2, medium: 3, low: 1 },
    demo: true,
  },
  {
    id: "demo-scan-1825",
    projectName: "customer-portal",
    createdAt: "2026-12-01T09:42:00.000Z",
    status: "completed",
    kind: "repository",
    languages: ["TypeScript", "Python"],
    totalFiles: 91,
    totalFindings: 9,
    securityScore: 81,
    severityCounts: { critical: 1, high: 2, medium: 4, low: 2 },
    demo: true,
  },
];

export const demoFindings: Finding[] = [
  {
    id: "demo-finding-sqli",
    name: "User-controlled SQL query construction",
    cweId: "CWE-89",
    severity: "high",
    confidence: 0.96,
    filePath: "src/data/user_repository.py",
    lineNumber: 4,
    category: "SQL Injection",
    language: "Python",
    explanation:
      "The function builds a SQL statement by joining a request-derived email value into the query text. The database receives a changed statement rather than a value-only parameter.",
    impact:
      "A crafted value could alter the query's intended filtering and expose or modify records outside the requester's scope.",
    recommendation:
      "Use the database driver's parameterized query interface so the email is passed as data, not concatenated into SQL.",
    originalCode: [
      "import sqlite3",
      "",
      "def find_user(conn: sqlite3.Connection, email: str):",
      "    query = \"SELECT id, email FROM users WHERE email = '\" + email + \"'\"",
      "    return conn.execute(query).fetchall()",
    ].join("\n"),
    suggestedCode: [
      "import sqlite3",
      "",
      "def find_user(conn: sqlite3.Connection, email: str):",
      "    query = \"SELECT id, email FROM users WHERE email = ?\"",
      "    return conn.execute(query, (email,)).fetchall()",
    ].join("\n"),
    evidence: {
      sourceLine: 3,
      sinkLine: 5,
      vulnerableLine: 4,
      sourceLabel: "Function argument: email",
      sinkLabel: "SQLite query execution",
      code: "email → query string → conn.execute()",
    },
    demo: true,
    patchAvailable: false,
  },
  {
    id: "demo-finding-xss",
    name: "Unescaped request value written to response",
    cweId: "CWE-79",
    severity: "medium",
    confidence: 0.91,
    filePath: "src/web/SearchServlet.java",
    lineNumber: 8,
    category: "Cross-Site Scripting",
    language: "Java",
    explanation:
      "A request parameter is sent directly to the response writer. If the response is interpreted as HTML, untrusted text may be treated as markup.",
    impact:
      "A visitor could receive attacker-controlled content in a trusted page context, affecting the integrity of the page and its user session.",
    recommendation:
      "Render the value with a context-aware HTML encoder or use a framework template that escapes output by default.",
    originalCode: [
      "String term = request.getParameter(\"q\");",
      "response.setContentType(\"text/html\");",
      "response.getWriter().write(\"<p>Results for: \" + term + \"</p>\");",
    ].join("\n"),
    suggestedCode: [
      "String term = request.getParameter(\"q\");",
      "response.setContentType(\"text/html\");",
      "String safeTerm = htmlEncoder.encodeForHTML(term);",
      "response.getWriter().write(\"<p>Results for: \" + safeTerm + \"</p>\");",
    ].join("\n"),
    evidence: {
      sourceLine: 1,
      sinkLine: 3,
      vulnerableLine: 3,
      sourceLabel: "HTTP query parameter: q",
      sinkLabel: "HTML response writer",
      code: "request.getParameter() → response.getWriter()",
    },
    demo: true,
    patchAvailable: false,
  },
  {
    id: "demo-finding-path",
    name: "User-controlled file path",
    cweId: "CWE-22",
    severity: "low",
    confidence: 0.88,
    filePath: "src/storage/archive_reader.py",
    lineNumber: 5,
    category: "Path Traversal",
    language: "Python",
    explanation:
      "A filename derived from user input is joined to a storage directory and opened without verifying that the resolved path remains inside that directory.",
    impact:
      "If an input escapes the intended storage root, the application may read files that were not meant to be exposed through this feature.",
    recommendation:
      "Resolve the candidate path and verify it is contained by the configured storage root before opening it.",
    originalCode: [
      "from pathlib import Path",
      "",
      "def read_archive(root: Path, filename: str):",
      "    candidate = root / filename",
      "    return candidate.open(\"rb\").read()",
    ].join("\n"),
    suggestedCode: [
      "from pathlib import Path",
      "",
      "def read_archive(root: Path, filename: str):",
      "    safe_root = root.resolve()",
      "    candidate = (safe_root / filename).resolve()",
      "    if safe_root not in candidate.parents:",
      "        raise ValueError(\"File must remain inside the storage root\")",
      "    return candidate.open(\"rb\").read()",
    ].join("\n"),
    evidence: {
      sourceLine: 3,
      sinkLine: 5,
      vulnerableLine: 4,
      sourceLabel: "Function argument: filename",
      sinkLabel: "Filesystem open()",
      code: "filename → root / filename → open()",
    },
    demo: true,
    patchAvailable: false,
  },
];

export const severityOrder: Severity[] = ["critical", "high", "medium", "low"];

export const dashboardSeverity = severityOrder.map((severity) => ({
  severity,
  count: demoScans.reduce((sum, scan) => sum + scan.severityCounts[severity], 0),
}));

export const demoLanguageCounts = [
  { language: "Python", findings: 14 },
  { language: "JavaScript", findings: 9 },
  { language: "Java", findings: 6 },
  { language: "C++", findings: 2 },
];

export const demoCweCounts = [
  { category: "Injection", count: 11 },
  { category: "XSS", count: 7 },
  { category: "Path handling", count: 5 },
  { category: "Credentials", count: 3 },
];

export const demoTrend = [
  { day: "Nov 30", findings: 18 },
  { day: "Dec 1", findings: 16 },
  { day: "Dec 2", findings: 15 },
  { day: "Dec 3", findings: 11 },
  { day: "Dec 4", findings: 9 },
  { day: "Dec 5", findings: 8 },
  { day: "Dec 6", findings: 6 },
];