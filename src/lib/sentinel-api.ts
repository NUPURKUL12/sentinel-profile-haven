import { z } from "zod";

import type {
  ApiIssue,
  CodeScanSubmission,
  Finding,
  RepositoryScanSubmission,
  ScanDetail,
  ScanRecord,
} from "@/lib/sentinel-types";

const scanStatusSchema = z.enum(["queued", "running", "completed", "failed"]);
const severitySchema = z.enum(["critical", "high", "medium", "low"]);

const scanRecordSchema = z.object({
  id: z.string().min(1),
  projectName: z.string().min(1),
  createdAt: z.string(),
  status: scanStatusSchema,
  kind: z.enum(["code", "repository"]),
  languages: z.array(z.string()),
  totalFiles: z.number().int().nonnegative(),
  totalFindings: z.number().int().nonnegative(),
  securityScore: z.number().min(0).max(100).nullable(),
  severityCounts: z.object({
    critical: z.number().int().nonnegative(),
    high: z.number().int().nonnegative(),
    medium: z.number().int().nonnegative(),
    low: z.number().int().nonnegative(),
  }),
  demo: z.boolean().optional().default(false),
});

const findingSchema = z.object({
  id: z.string().min(1),
  name: z.string(),
  cweId: z.string(),
  severity: severitySchema,
  confidence: z.number().min(0).max(1),
  filePath: z.string(),
  lineNumber: z.number().int().positive(),
  category: z.string(),
  language: z.string(),
  explanation: z.string(),
  impact: z.string(),
  recommendation: z.string(),
  originalCode: z.string(),
  suggestedCode: z.string(),
  evidence: z.object({
    sourceLine: z.number().int().positive(),
    sinkLine: z.number().int().positive(),
    vulnerableLine: z.number().int().positive(),
    sourceLabel: z.string(),
    sinkLabel: z.string(),
    code: z.string(),
  }),
  demo: z.boolean().optional().default(false),
  patchAvailable: z.boolean().optional().default(false),
});

const analysisApiUrl = (import.meta.env["VITE_ANALYSIS_API_URL"] ?? "").replace(/\/+$/, "");

export const isAnalysisApiConfigured = analysisApiUrl.length > 0;

export class AnalysisApiError extends Error {
  readonly issue: ApiIssue;

  constructor(issue: ApiIssue) {
    super(issue.message);
    this.name = "AnalysisApiError";
    this.issue = issue;
  }
}

async function requestJson(path: string, init?: RequestInit): Promise<unknown> {
  if (!analysisApiUrl) {
    throw new AnalysisApiError({
      kind: "unavailable",
      message: "The analysis service is not connected. No scan or report request was sent.",
    });
  }

  let response: Response;
  try {
    response = await fetch(`${analysisApiUrl}${path}`, {
      ...init,
      headers: {
        Accept: "application/json",
        ...(init?.body instanceof FormData ? {} : { "Content-Type": "application/json" }),
        ...init?.headers,
      },
    });
  } catch {
    throw new AnalysisApiError({
      kind: "network",
      message: "The analysis service could not be reached. No result is available yet.",
    });
  }

  if (!response.ok) {
    throw new AnalysisApiError({
      kind: "http",
      message: `The analysis service returned an error (${response.status}).`,
      status: response.status,
    });
  }

  try {
    return await response.json();
  } catch {
    throw new AnalysisApiError({
      kind: "invalid-response",
      message: "The analysis service returned an unreadable response.",
    });
  }
}

function parseResponse<T>(schema: z.ZodType<T>, value: unknown): T {
  const parsed = schema.safeParse(value);
  if (!parsed.success) {
    throw new AnalysisApiError({
      kind: "invalid-response",
      message: "The analysis service response did not match the expected scan format.",
    });
  }
  return parsed.data;
}

export async function submitCodeScan(input: CodeScanSubmission): Promise<ScanRecord> {
  const value = await requestJson("/api/scans/code", {
    method: "POST",
    body: JSON.stringify(input),
  });
  return parseResponse(scanRecordSchema, value);
}

export async function submitRepositoryScan(input: RepositoryScanSubmission): Promise<ScanRecord> {
  if (input.archive) {
    const body = new FormData();
    body.append("archive", input.archive);
    body.append("projectName", input.projectName);
    body.append("languages", JSON.stringify(input.languages));
    body.append("configuration", input.configuration);
    const value = await requestJson("/api/scans/repository", { method: "POST", body });
    return parseResponse(scanRecordSchema, value);
  }

  const value = await requestJson("/api/scans/repository", {
    method: "POST",
    body: JSON.stringify({
      projectName: input.projectName,
      repositoryUrl: input.repositoryUrl,
      languages: input.languages,
      configuration: input.configuration,
    }),
  });
  return parseResponse(scanRecordSchema, value);
}

export async function getScan(scanId: string): Promise<ScanRecord> {
  const value = await requestJson(`/api/scans/${encodeURIComponent(scanId)}`);
  return parseResponse(scanRecordSchema, value);
}

export async function getScanResults(scanId: string): Promise<ScanDetail> {
  const value = await requestJson(`/api/scans/${encodeURIComponent(scanId)}/results`);
  const schema = scanRecordSchema.extend({ findings: z.array(findingSchema) });
  return parseResponse(schema, value);
}

export async function listScans(): Promise<ScanRecord[]> {
  const value = await requestJson("/api/projects");
  return parseResponse(z.array(scanRecordSchema), value);
}

export async function getFinding(findingId: string): Promise<Finding> {
  const value = await requestJson(`/api/findings/${encodeURIComponent(findingId)}`);
  return parseResponse(findingSchema, value);
}

export async function requestFindingExplanation(findingId: string): Promise<Finding> {
  const value = await requestJson(`/api/findings/${encodeURIComponent(findingId)}/explain`, {
    method: "POST",
  });
  return parseResponse(findingSchema, value);
}

export async function requestFindingFix(findingId: string): Promise<Finding> {
  const value = await requestJson(`/api/findings/${encodeURIComponent(findingId)}/fix`, {
    method: "POST",
  });
  return parseResponse(findingSchema, value);
}

export async function downloadReport(scanId: string, format: "pdf" | "json"): Promise<Blob> {
  if (!analysisApiUrl) {
    throw new AnalysisApiError({
      kind: "unavailable",
      message: "Reports are unavailable because the analysis service is not connected.",
    });
  }

  let response: Response;
  try {
    response = await fetch(`${analysisApiUrl}/api/reports/${encodeURIComponent(scanId)}/${format}`, {
      headers: { Accept: format === "pdf" ? "application/pdf" : "application/json" },
    });
  } catch {
    throw new AnalysisApiError({
      kind: "network",
      message: "The analysis service could not be reached. No report was downloaded.",
    });
  }

  if (!response.ok) {
    throw new AnalysisApiError({
      kind: "http",
      message: `The report service returned an error (${response.status}).`,
      status: response.status,
    });
  }
  return response.blob();
}