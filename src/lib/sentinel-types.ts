export type Severity = "critical" | "high" | "medium" | "low";
export type ScanStatus = "queued" | "running" | "completed" | "failed";
export type ScanKind = "code" | "repository";

export interface CodeEvidence {
  sourceLine: number;
  sinkLine: number;
  vulnerableLine: number;
  sourceLabel: string;
  sinkLabel: string;
  code: string;
}

export interface Finding {
  id: string;
  name: string;
  cweId: string;
  severity: Severity;
  confidence: number;
  filePath: string;
  lineNumber: number;
  category: string;
  language: string;
  explanation: string;
  impact: string;
  recommendation: string;
  originalCode: string;
  suggestedCode: string;
  evidence: CodeEvidence;
  demo: boolean;
  patchAvailable: boolean;
}

export interface ScanRecord {
  id: string;
  projectName: string;
  createdAt: string;
  status: ScanStatus;
  kind: ScanKind;
  languages: string[];
  totalFiles: number;
  totalFindings: number;
  securityScore: number | null;
  severityCounts: Record<Severity, number>;
  demo: boolean;
}

export interface ScanDetail extends ScanRecord {
  findings: Finding[];
}

export interface CodeScanSubmission {
  projectName: string;
  language: string;
  sourceCode: string;
}

export interface RepositoryScanSubmission {
  projectName: string;
  repositoryUrl?: string;
  archive?: File;
  languages: string[];
  configuration: "standard" | "deep";
}

export interface ApiIssue {
  kind: "unavailable" | "network" | "http" | "invalid-response";
  message: string;
  status?: number;
}