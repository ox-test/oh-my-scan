import type { ZodType } from "zod";
import {
  apiErrorResponseSchema,
  findingSourceResponseSchema,
  issueDetailResponseSchema,
  issuesResponseSchema,
  projectResourceSchema,
  projectsResponseSchema,
  scanResourceSchema,
  scansResponseSchema,
  type FindingSourceResponse,
  type IssueDetailResponse,
  type ProjectResource,
  type ScanResource,
} from "../shared/api-contracts";

export class ApiClientError extends Error {
  constructor(readonly code: string, message: string, readonly status: number) {
    super(message);
    this.name = "ApiClientError";
  }
}

async function request<T>(path: string, schema: ZodType<T>, init?: RequestInit): Promise<T> {
  let response: Response;
  try {
    response = await fetch(path, {
      ...init,
      headers: init?.body === undefined
        ? init?.headers
        : { "Content-Type": "application/json; charset=utf-8", ...init.headers },
    });
  } catch (error) {
    if (error instanceof DOMException && error.name === "AbortError") throw error;
    if (typeof error === "object" && error !== null && "name" in error && error.name === "AbortError") throw error;
    throw new ApiClientError("network_error", "The local service could not be reached.", 0);
  }
  const contentType = response.headers.get("content-type");
  const parts = contentType?.split(";").map((part) => part.trim()) ?? [];
  if (
    parts[0]?.toLowerCase() !== "application/json"
    || parts.length > 2
    || (parts[1] !== undefined && !/^charset\s*=\s*(?:"utf-8"|utf-8)$/iu.test(parts[1]))
  ) {
    throw new ApiClientError("invalid_response", "The local service returned a non-JSON response.", response.status);
  }
  let body: unknown;
  try {
    body = await response.json();
  } catch {
    throw new ApiClientError("invalid_response", "The local service returned an invalid response.", response.status);
  }
  if (!response.ok) {
    const parsed = apiErrorResponseSchema.safeParse(body);
    if (!parsed.success) {
      throw new ApiClientError("invalid_response", "The local service returned an invalid error response.", response.status);
    }
    throw new ApiClientError(parsed.data.error.code, parsed.data.error.message, response.status);
  }
  const parsed = schema.safeParse(body);
  if (!parsed.success) {
    throw new ApiClientError("invalid_response", "The local service returned data that failed validation.", response.status);
  }
  return parsed.data;
}

function mismatch(): never {
  throw new ApiClientError("invalid_response", "The local service returned data for a different resource.", 200);
}

export const api = {
  projects: async (signal?: AbortSignal): Promise<ProjectResource[]> => (await request("/api/projects", projectsResponseSchema, { signal })).items,
  project: async (projectId: number, signal?: AbortSignal): Promise<ProjectResource> => {
    const value = await request(`/api/projects/${projectId}`, projectResourceSchema, { signal });
    if (value.project.id !== projectId) mismatch();
    return value;
  },
  registerProject: (input: { name: string; repositoryUrl: string }): Promise<ProjectResource> =>
    request("/api/projects", projectResourceSchema, { method: "POST", body: JSON.stringify(input) }),
  retryProjectOnboarding: async (projectId: number): Promise<ProjectResource> => {
    const value = await request(`/api/projects/${projectId}/retry-onboarding`, projectResourceSchema, {
      method: "POST",
      body: "{}",
    });
    if (value.project.id !== projectId) mismatch();
    return value;
  },
  scans: async (projectId: number, signal?: AbortSignal): Promise<ScanResource[]> => {
    const value = await request(`/api/projects/${projectId}/scans`, scansResponseSchema, { signal });
    if (value.projectId !== projectId || value.items.some(({ scan }) => scan.projectId !== projectId)) mismatch();
    return value.items;
  },
  scan: async (projectId: number, scanId: number, signal?: AbortSignal): Promise<ScanResource> => {
    const value = await request(`/api/projects/${projectId}/scans/${scanId}`, scanResourceSchema, { signal });
    if (value.scan.projectId !== projectId || value.scan.id !== scanId) mismatch();
    return value;
  },
  createScan: async (projectId: number): Promise<ScanResource> => {
    const value = await request(`/api/projects/${projectId}/scans`, scanResourceSchema, { method: "POST", body: "{}" });
    if (value.scan.projectId !== projectId) mismatch();
    return value;
  },
  issues: async (projectId: number, scanId: number, query: URLSearchParams, signal?: AbortSignal) => {
    const value = await request(`/api/projects/${projectId}/scans/${scanId}/issues${query.size > 0 ? `?${query}` : ""}`, issuesResponseSchema, { signal });
    if (value.projectId !== projectId || value.scanId !== scanId) mismatch();
    return value;
  },
  issue: async (projectId: number, scanId: number, issueId: number, findingId?: number, signal?: AbortSignal): Promise<IssueDetailResponse> => {
    const query = findingId === undefined ? "" : `?findingId=${findingId}`;
    const value = await request(`/api/projects/${projectId}/scans/${scanId}/issues/${issueId}${query}`, issueDetailResponseSchema, { signal });
    if (
      value.projectId !== projectId
      || value.scanId !== scanId
      || value.issue.id !== issueId
      || (findingId !== undefined && value.selectedFinding.id !== findingId)
    ) mismatch();
    return value;
  },
  source: (projectId: number, scanId: number, issueId: number, findingId: number, signal?: AbortSignal): Promise<FindingSourceResponse> =>
    request(
      `/api/projects/${projectId}/scans/${scanId}/issues/${issueId}/findings/${findingId}/source`,
      findingSourceResponseSchema,
      { signal },
    ),
};
