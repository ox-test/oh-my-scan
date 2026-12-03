import { once } from "node:events";
import { get as httpGet } from "node:http";
import request from "supertest";
import { describe, expect, it } from "vitest";
import {
  apiErrorResponseSchema,
  findingSourceResponseSchema,
  issueDetailResponseSchema,
  issuesResponseSchema,
  projectResourceSchema,
  projectsResponseSchema,
  scanResourceSchema,
  scansResponseSchema,
} from "../../shared/api-contracts.js";
import { normalizedFindingEvidenceStructuralSchema, type Project, type Scan, type SourceExcerpt } from "../../shared/domain.js";
import { createApp } from "../app.js";
import { IssueService } from "../issues/issue-service.js";
import { FindingSourceService } from "../issues/source-service.js";
import type { RepositorySourcePort, SourceCheckout } from "../ports.js";
import { ProjectService } from "../projects/project-service.js";
import { ScanService } from "../scans/scan-service.js";
import type { VisibleFindingSourceData, VisibleIssueData, VisibleIssues } from "../store/contracts.js";
import { StateRepositoryError } from "../store/errors.js";

const createdAt = "2026-01-01T00:00:00.000Z";
const commitSha = "a".repeat(40);
const repositoryUrl = "https://github.com/example/project";
const model = {
  domains: [{ name: "Runtime", impactTags: ["runtime"] }],
  applicableCwes: ["CWE-95"],
  severityTaxonomy: { critical: "c", high: "h", medium: "m", low: "l", info: "i" },
  assessmentRules: ["Assess runtime impact."],
};
const location = { file: "src/app.ts", line: 1, column: 1 };
const remediation = {
  outcome: "manual_required" as const,
  remediationConfidence: "low" as const,
  remediationExplanation: "Manual review is required.",
  limitations: ["Runtime context is unavailable."],
  whyNotGenerated: "A safe patch cannot be grounded.",
};
const issueSummary = {
  id: 3,
  ruleId: "rule.eval",
  cwe: "CWE-95",
  title: "Dynamic evaluation",
  description: "Untrusted input reaches eval.",
  status: "new" as const,
  severity: "critical" as const,
  severityConfidence: "high" as const,
  impactTags: ["runtime"],
  primaryLocation: location,
};
const triage = {
  reachability: {
    confidence: "high" as const,
    rationale: "Reachable.",
    evidence: [{ file: "src/app.ts", line: 1, explanation: "Direct call." }],
    relevantCodeLocations: [],
    prerequisites: [],
  },
  severity: {
    level: "critical" as const,
    confidence: "high" as const,
    rationale: "Runtime compromise.",
    impact: "Arbitrary code execution.",
    impactTags: ["runtime"],
  },
};

class ApiState {
  readonly internalProject: Project = {
    id: 1, name: "Example", repositoryUrl, stage: "completed", securityModel: model, error: null, createdAt,
  };
  readonly completed = {
    scan: { id: 2, projectId: 1, stage: "completed" as const, commitSha, error: null, createdAt },
    newCount: 1,
    openCount: 0,
  };
  notifiedProjects = 0;
  notifiedScans = 0;
  projectStage: "completed" | "failed" | "queued" = "completed";
  projectError: string | null = null;

  async createProject(): Promise<Project> { return this.internalProject; }
  retryProjectOnboarding(id: number): Project {
    if (id !== 1) throw new StateRepositoryError("not_found", "missing");
    if (this.projectStage !== "failed") throw new StateRepositoryError("invalid_state", "not failed");
    this.projectStage = "queued";
    this.projectError = null;
    return { ...this.internalProject, stage: "queued", securityModel: null, error: null };
  }
  getProjectResource(id: number) {
    if (id !== 1) return null;
    return projectResourceSchema.parse({
      project: { id: 1, name: "Example", repositoryUrl, stage: this.projectStage, error: this.projectError, createdAt },
      latestCompletedScanId: 2,
      counts: { newCount: 1, openCount: 0 },
    });
  }
  listProjectResources() { return [this.getProjectResource(1)!]; }

  async createScan(): Promise<Scan> {
    return { id: 8, projectId: 1, stage: "queued", commitSha: null, error: null, createdAt };
  }
  getScanResource(projectId: number, scanId: number) {
    if (projectId !== 1) return null;
    if (scanId === 2) return this.completed;
    if (scanId === 8) return {
      scan: { id: 8, projectId: 1, stage: "queued" as const, commitSha: null, error: null, createdAt },
      newCount: null,
      openCount: null,
    };
    if (scanId === 9) return {
      scan: { id: 9, projectId: 1, stage: "saving" as const, commitSha, error: null, createdAt },
      newCount: null,
      openCount: null,
    };
    return null;
  }
  listScanResources(projectId: number) {
    return projectId === 1 ? [this.getScanResource(1, 8)!, this.completed] : [];
  }

  listVisibleIssues(): VisibleIssues {
    return {
      scanStage: "completed", projectId: 1, scanId: 2,
      counts: { newCount: 1, openCount: 0 }, availableImpactTags: ["runtime"], filteredCount: 1,
      items: [issueSummary],
    };
  }
  getVisibleIssue(_projectId: number, _scanId: number, issueId: number): VisibleIssueData | null {
    if (issueId !== 3) return null;
    return {
      projectId: 1, scanId: 2, commitSha, issue: issueSummary, triage,
      findings: [
        { id: 4, sarifHash: "b".repeat(64), primaryLocation: location, remediation },
        {
          id: 5, sarifHash: "c".repeat(64), primaryLocation: { ...location, line: 2 },
          trace: [{ kind: "sink", location: { ...location, line: 2 }, explanation: "Sink." }], remediation,
        },
      ],
    };
  }
  getVisibleFindingSourceData(
    _projectId: number, _scanId: number, issueId: number, findingId: number,
  ): VisibleFindingSourceData | null {
    if (issueId !== 3 || findingId !== 4) return null;
    return {
      repositoryUrl,
      commitSha,
      evidence: normalizedFindingEvidenceStructuralSchema.parse({
        fingerprint: "fp", sarif: { marker: "finding" }, sarifHash: "b".repeat(64),
        issueMetadata: { ruleId: "rule.eval", cwe: "CWE-95", title: "Dynamic evaluation", description: "Untrusted input reaches eval." },
        primaryLocation: location, trace: [],
      }),
    };
  }
}

class ApiCheckout implements SourceCheckout {
  readonly rootPath = "/private/checkout";
  readonly commitSha = commitSha;
  cleanupCalls = 0;
  async cleanup(): Promise<void> { this.cleanupCalls += 1; }
}

class ApiSource implements RepositorySourcePort {
  readonly checkout = new ApiCheckout();
  readonly commits: string[] = [];
  fail = false;
  blockUntilAbort = false;
  abortObserved = 0;
  lastSignal: AbortSignal | undefined;
  private markStarted!: () => void;
  private markAborted!: () => void;
  readonly started = new Promise<void>((resolve) => { this.markStarted = resolve; });
  readonly aborted = new Promise<void>((resolve) => { this.markAborted = resolve; });
  async resolveDefaultCommit(): Promise<string> { throw new Error("HEAD must not be resolved"); }
  async materializeCommit(
    _url: string,
    sha: string,
    _workspace: unknown,
    signal?: AbortSignal,
  ): Promise<SourceCheckout> {
    this.commits.push(sha);
    this.lastSignal = signal;
    if (this.blockUntilAbort) {
      this.markStarted();
      return new Promise((_resolve, reject) => {
        const onAbort = (): void => {
          this.abortObserved += 1;
          this.markAborted();
          reject(new Error("/private/client-disconnect"));
        };
        signal?.addEventListener("abort", onAbort, { once: true });
        if (signal?.aborted === true) onAbort();
      });
    }
    return this.checkout;
  }
  async cleanupWorkspace(): Promise<void> { throw new Error("owner cleanup is forbidden"); }
  async buildRepositorySource(): Promise<string> { throw new Error("unused"); }
  async buildFindingSourceContext(): Promise<never> { throw new Error("unused"); }
  async loadFindingSourceExcerpts(): Promise<readonly SourceExcerpt[]> {
    if (this.fail) throw new Error("/private/source-failure");
    return [{ location, startLine: 1, lines: ["eval(input)"] }];
  }
}

function fixture() {
  const state = new ApiState();
  const source = new ApiSource();
  const clock = { now: () => new Date(createdAt) };
  const projects = new ProjectService(state, { notify: () => { state.notifiedProjects += 1; } }, clock);
  const scans = new ScanService(state, { notify: () => { state.notifiedScans += 1; } }, clock);
  const issues = new IssueService(state);
  const sources = new FindingSourceService(state, source);
  return { app: createApp({ projects, scans, issues, sources, jsonBodyLimitBytes: 256 }), state, source };
}

function expectJsonError(response: request.Response, status: number, code: string): void {
  expect(response.status).toBe(status);
  expect(response.headers["cache-control"]).toBe("no-store");
  expect(response.headers["content-type"]).toMatch(/^application\/json/u);
  expect(apiErrorResponseSchema.parse(response.body).error.code).toBe(code);
  expect(JSON.stringify(response.body)).not.toMatch(/private|stack|sqlite/iu);
}

describe("Phase 6 HTTP API", () => {
  it("returns schema-valid no-store health/project/scan resources without provider output", async () => {
    const { app } = fixture();
    const health = await request(app).get("/api/health");
    expect(health.status).toBe(200);
    expect(health.headers["cache-control"]).toBe("no-store");
    const projects = await request(app).get("/api/projects");
    expect(projectsResponseSchema.parse(projects.body).items).toHaveLength(1);
    expect(JSON.stringify(projects.body)).not.toContain("securityModel");
    projectResourceSchema.parse((await request(app).get("/api/projects/1")).body);
    const scans = await request(app).get("/api/projects/1/scans");
    scansResponseSchema.parse(scans.body);
    expect(scans.body.items[0]).toMatchObject({ newCount: null, openCount: null });
    expect(scans.body.items[1]).toMatchObject({ newCount: 1, openCount: 0 });
    scanResourceSchema.parse((await request(app).get("/api/projects/1/scans/2")).body);
  });

  it("returns 202 only after durable project/scan creation and rejects unknown scan-list owners", async () => {
    const { app, state } = fixture();
    const project = await request(app).post("/api/projects")
      .set("Content-Type", "application/json; charset=utf-8").send({ name: "Example", repositoryUrl });
    expect(project.status).toBe(202);
    projectResourceSchema.parse(project.body);
    expect(state.notifiedProjects).toBe(1);
    const scan = await request(app).post("/api/projects/1/scans")
      .set("Content-Type", "application/json").send({});
    expect(scan.status).toBe(202);
    expect(scanResourceSchema.parse(scan.body).scan.stage).toBe("queued");
    expect(state.notifiedScans).toBe(1);
    expectJsonError(await request(app).get("/api/projects/999/scans"), 404, "not_found");
  });

  it("retries failed onboarding on the same project and conflicts otherwise", async () => {
    const { app, state } = fixture();
    state.projectStage = "failed";
    state.projectError = "Analysis returned invalid output.";
    const retried = await request(app).post("/api/projects/1/retry-onboarding")
      .set("Content-Type", "application/json").send({});
    expect(retried.status).toBe(202);
    expect(projectResourceSchema.parse(retried.body).project).toMatchObject({ id: 1, stage: "queued", error: null });
    expect(state.notifiedProjects).toBe(1);
    expectJsonError(
      await request(app).post("/api/projects/1/retry-onboarding").set("Content-Type", "application/json").send({}),
      409,
      "project_not_failed",
    );
    expectJsonError(
      await request(app).post("/api/projects/999/retry-onboarding").set("Content-Type", "application/json").send({}),
      404,
      "not_found",
    );
    expectJsonError(
      await request(app).post("/api/projects/1/retry-onboarding").set("Content-Type", "application/json").send({ extra: true }),
      400,
      "invalid_request",
    );
  });

  it("filters visible TP issues and returns persisted default/explicit finding detail", async () => {
    const { app } = fixture();
    const list = await request(app).get("/api/projects/1/scans/2/issues")
      .query({ status: "new", severity: "critical", impactTag: "runtime" });
    expect(issuesResponseSchema.parse(list.body)).toMatchObject({ filteredCount: 1 });
    expect(JSON.stringify(list.body)).not.toMatch(/verdict|Uncertain|FP/u);
    const first = await request(app).get("/api/projects/1/scans/2/issues/3");
    expect(issueDetailResponseSchema.parse(first.body)).toMatchObject({
      selectedFinding: { id: 4, trace: [] },
      navigation: { position: 1, count: 2, previousFindingId: null, nextFindingId: 5 },
    });
    const second = await request(app).get("/api/projects/1/scans/2/issues/3?findingId=5");
    expect(issueDetailResponseSchema.parse(second.body)).toMatchObject({
      selectedFinding: { id: 5 }, navigation: { position: 2, count: 2, previousFindingId: 4, nextFindingId: null },
    });
    expectJsonError(await request(app).get("/api/projects/1/scans/2/issues/3?findingId=999"), 404, "not_found");
  });

  it("gates all issue resources on completion and isolates exact-SHA source loading", async () => {
    const { app, source } = fixture();
    expectJsonError(await request(app).get("/api/projects/1/scans/9/issues"), 409, "scan_not_completed");
    expectJsonError(await request(app).get("/api/projects/1/scans/9/issues/3"), 409, "scan_not_completed");
    expectJsonError(await request(app).get("/api/projects/1/scans/9/issues/3/findings/4/source"), 409, "scan_not_completed");
    const response = await request(app).get("/api/projects/1/scans/2/issues/3/findings/4/source");
    expect(findingSourceResponseSchema.parse(response.body)).toMatchObject({ commitSha, findingId: 4 });
    expect(source.commits).toEqual([commitSha]);
    expect(source.checkout.cleanupCalls).toBe(1);
    await new Promise<void>((resolve) => { setImmediate(resolve); });
    expect(source.lastSignal?.aborted).toBe(false);
    expect((await request(app).get("/api/projects/1/scans/2/issues/3")).status).toBe(200);
    source.fail = true;
    expectJsonError(
      await request(app).get("/api/projects/1/scans/2/issues/3/findings/4/source"),
      503,
      "source_unavailable",
    );
    expect((await request(app).get("/api/projects/1/scans/2/issues/3")).status).toBe(200);
  });

  it("propagates a response-side client disconnect into the exact source operation", async () => {
    const { app, source } = fixture();
    source.blockUntilAbort = true;
    const server = app.listen(0, "127.0.0.1");
    try {
      await once(server, "listening");
      const address = server.address();
      if (address === null || typeof address === "string") throw new Error("Expected TCP address");
      const client = httpGet({
        host: "127.0.0.1",
        port: address.port,
        path: "/api/projects/1/scans/2/issues/3/findings/4/source",
      });
      client.on("error", () => undefined);
      await source.started;
      client.destroy();
      await source.aborted;
      expect(source.abortObserved).toBe(1);
      expect(source.lastSignal?.aborted).toBe(true);
    } finally {
      await new Promise<void>((resolve) => { server.close(() => resolve()); });
    }
  });

  it("returns not-found for every cross-owner, hidden issue, or unrelated finding lookup", async () => {
    const { app } = fixture();
    expectJsonError(await request(app).get("/api/projects/2/scans/2/issues"), 404, "not_found");
    expectJsonError(await request(app).get("/api/projects/1/scans/222/issues"), 404, "not_found");
    expectJsonError(await request(app).get("/api/projects/1/scans/2/issues/999"), 404, "not_found");
    expectJsonError(
      await request(app).get("/api/projects/1/scans/2/issues/3/findings/5/source"),
      404,
      "not_found",
    );
  });

  it("returns bounded JSON errors for media, charset, body, params, queries, routes, and methods", async () => {
    const { app } = fixture();
    expectJsonError(await request(app).post("/api/projects").send("text"), 415, "unsupported_media_type");
    expectJsonError(
      await request(app).post("/api/projects").set("Content-Type", "application/json; charset=latin1").send("{}"),
      415, "unsupported_media_type",
    );
    expectJsonError(
      await request(app).post("/api/projects").set("Content-Type", "application/json").send('{"name":'),
      400, "invalid_json",
    );
    expectJsonError(
      await request(app).post("/api/projects").set("Content-Type", "application/json")
        .send({ name: "x".repeat(300), repositoryUrl }),
      413, "request_too_large",
    );
    expectJsonError(
      await request(app).post("/api/projects/1/scans").set("Content-Type", "application/json").send({ extra: true }),
      400, "invalid_request",
    );
    expectJsonError(await request(app).get("/api/projects/01"), 400, "invalid_request");
    expectJsonError(await request(app).get("/api/health?unknown=x"), 400, "invalid_request");
    expectJsonError(await request(app).get("/api/projects/1?unknown=x"), 400, "invalid_request");
    expectJsonError(await request(app).get("/api/projects/1/scans/2/issues?unknown=x"), 400, "invalid_request");
    expectJsonError(await request(app).get("/api/projects/1/scans/2/issues?status=new&status=new"), 400, "invalid_request");
    expectJsonError(await request(app).get("/api/missing"), 404, "not_found");
    expectJsonError(await request(app).delete("/api/projects/1"), 404, "not_found");
    expectJsonError(
      await request(app).get("/api/projects").set("Content-Type", "application/json").send({ unexpected: true }),
      400,
      "invalid_request",
    );
  });
});
