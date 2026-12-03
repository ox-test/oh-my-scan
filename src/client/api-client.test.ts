import { afterEach, describe, expect, it, vi } from "vitest";
import { api, ApiClientError } from "./api-client";

const createdAt = "2026-01-01T00:00:00.000Z";
const commitSha = "a".repeat(40);
const repositoryUrl = "https://github.com/example/project";
const project = (id = 1) => ({ project: { id, name: "Example", repositoryUrl, stage: "completed" as const, error: null, createdAt }, latestCompletedScanId: 2, counts: { newCount: 0, openCount: 0 } });
const scan = (projectId = 1, scanId = 2) => ({ scan: { id: scanId, projectId, stage: "completed" as const, commitSha, error: null, createdAt }, newCount: 0, openCount: 0 });
const issue = {
  id: 7, ruleId: "rule", cwe: "CWE-95", title: "Issue", description: "Description.", status: "new" as const,
  severity: "high" as const, severityConfidence: "high" as const, impactTags: ["runtime"], primaryLocation: { file: "src/app.ts", line: 1 },
};
const remediation = { outcome: "manual_required" as const, remediationConfidence: "low" as const, remediationExplanation: "Manual work.", limitations: [], whyNotGenerated: "Context missing." };
const detail = (projectId = 1, scanId = 2, issueId = 7, findingId = 4) => ({
  scanStage: "completed" as const, projectId, scanId, commitSha, issue: { ...issue, id: issueId },
  triage: { reachability: { confidence: "high" as const, rationale: "Reachable.", evidence: [{ file: "src/app.ts", line: 1, explanation: "Call." }], relevantCodeLocations: [], prerequisites: [] }, severity: { level: "high" as const, confidence: "high" as const, rationale: "Impact.", impact: "Runtime.", impactTags: ["runtime"] } },
  selectedFinding: { id: findingId, sarifHash: "b".repeat(64), primaryLocation: { file: "src/app.ts", line: 1 }, trace: [], remediation },
  navigation: { position: 1, count: 1, previousFindingId: null, nextFindingId: null },
});

function response(value: unknown, contentType = "application/json; charset=UTF-8"): Response {
  return new Response(JSON.stringify(value), { status: 200, headers: { "Content-Type": contentType } });
}

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("typed API client boundary", () => {
  it("requires the exact JSON media contract before parsing", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => response({ items: [project()] }, "text/plain")));
    await expect(api.projects()).rejects.toEqual(expect.objectContaining({ code: "invalid_response" }));
    vi.stubGlobal("fetch", vi.fn(async () => response({ items: [project()] }, "application/json; charset=utf-8; profile=test")));
    await expect(api.projects()).rejects.toEqual(expect.objectContaining({ code: "invalid_response" }));
  });

  it("preserves AbortError and forwards the caller signal", async () => {
    let received: AbortSignal | null | undefined;
    vi.stubGlobal("fetch", vi.fn((_input: RequestInfo | URL, init?: RequestInit) => {
      received = init?.signal;
      return new Promise<Response>((_resolve, reject) => init?.signal?.addEventListener("abort", () => reject(new DOMException("Aborted", "AbortError")), { once: true }));
    }));
    const controller = new AbortController();
    const pending = api.project(1, controller.signal);
    controller.abort();
    await expect(pending).rejects.toMatchObject({ name: "AbortError" });
    expect(received).toBe(controller.signal);
  });

  it.each([
    ["project", () => api.project(1), project(2)],
    ["retried project", () => api.retryProjectOnboarding(1), project(2)],
    ["scans envelope", () => api.scans(1), { projectId: 2, items: [scan(1)] }],
    ["scan item owner", () => api.scans(1), { projectId: 1, items: [scan(2)] }],
    ["scan resource", () => api.scan(1, 2), scan(1, 3)],
    ["created scan owner", () => api.createScan(1), { ...scan(2, 8), scan: { ...scan(2, 8).scan, stage: "queued", commitSha: null }, newCount: null, openCount: null }],
    ["issues envelope", () => api.issues(1, 2, new URLSearchParams()), { scanStage: "completed", projectId: 2, scanId: 2, counts: { newCount: 0, openCount: 0 }, availableImpactTags: [], filteredCount: 0, items: [] }],
    ["issue owner", () => api.issue(1, 2, 7, 4), detail(1, 2, 8, 4)],
    ["selected finding", () => api.issue(1, 2, 7, 4), detail(1, 2, 7, 5)],
  ] as const)("rejects schema-valid mismatched %s data", async (_name, call, value) => {
    vi.stubGlobal("fetch", vi.fn(async () => response(value)));
    await expect(call()).rejects.toBeInstanceOf(ApiClientError);
    await expect(call()).rejects.toEqual(expect.objectContaining({ code: "invalid_response" }));
  });
});
