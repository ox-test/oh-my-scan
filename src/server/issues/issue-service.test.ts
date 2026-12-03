import { describe, expect, it } from "vitest";
import { normalizedFindingEvidenceStructuralSchema, type SourceExcerpt } from "../../shared/domain.js";
import type { IssueFilters } from "../../shared/api-contracts.js";
import type { RepositorySourcePort, SourceCheckout } from "../ports.js";
import type { VisibleFindingSourceData, VisibleIssueData, VisibleIssues } from "../store/contracts.js";
import { IssueServiceError } from "./errors.js";
import { IssueService } from "./issue-service.js";
import { FindingSourceService } from "./source-service.js";

const createdAt = "2026-01-01T00:00:00.000Z";
const commitSha = "a".repeat(40);
const repositoryUrl = "https://github.com/example/project";
const location = (line: number) => ({ file: "src/app.ts", line, column: 1 });
const remediation = {
  outcome: "generated" as const,
  remediationConfidence: "high" as const,
  remediationExplanation: "A bounded proposal.",
  proposedDiff: "--- a/src/app.ts\n+++ b/src/app.ts\n@@ -1 +1 @@\n-old\n+new",
  whatChanged: "Replaced the vulnerable call.",
  howThisAddressesIssue: "The unsafe behavior is removed.",
  validationRecommendations: ["Review the diff."],
  limitations: [],
};
const triage = {
  reachability: {
    confidence: "high" as const,
    rationale: "The path is reachable.",
    evidence: [{ file: "src/app.ts", line: 1, explanation: "Direct call." }],
    relevantCodeLocations: [],
    prerequisites: [],
  },
  severity: {
    level: "critical" as const,
    confidence: "high" as const,
    rationale: "Runtime compromise.",
    impact: "Arbitrary code execution.",
    impactTags: ["runtime", "integrity"],
  },
};
const summary = (id: number, status: "new" | "open", severity: "critical" | "high", tags: string[]) => ({
  id,
  ruleId: `rule-${id}`,
  cwe: "CWE-95",
  title: `Issue ${id}`,
  description: "Description.",
  status,
  severity,
  severityConfidence: "high" as const,
  impactTags: tags,
  primaryLocation: location(id),
});
const visibleList: VisibleIssues = {
  scanStage: "completed",
  projectId: 1,
  scanId: 2,
  counts: { newCount: 2, openCount: 1 },
  availableImpactTags: ["integrity", "runtime"],
  filteredCount: 3,
  items: [
    summary(3, "new", "critical", ["runtime", "integrity"]),
    summary(6, "open", "critical", ["runtime"]),
    summary(7, "new", "high", ["integrity"]),
  ],
};
const visibleDetail: VisibleIssueData = {
  projectId: 1,
  scanId: 2,
  commitSha,
  issue: visibleList.items[0]!,
  triage,
  findings: [
    { id: 4, sarifHash: "b".repeat(64), primaryLocation: location(1), remediation },
    {
      id: 5,
      sarifHash: "c".repeat(64),
      primaryLocation: location(2),
      trace: [
        { kind: "source", location: location(3), explanation: "Input." },
        { kind: "sink", location: location(2), explanation: "Sink." },
      ],
      remediation,
    },
  ],
};
const completedScan = {
  scan: { id: 2, projectId: 1, createdAt, stage: "completed" as const, commitSha, error: null },
  newCount: 2,
  openCount: 1,
};

function persistence(overrides: Record<string, unknown> = {}) {
  return {
    getScanResource: () => completedScan,
    listVisibleIssues: () => visibleList,
    getVisibleIssue: () => visibleDetail,
    getVisibleFindingSourceData: () => sourceData(),
    ...overrides,
  };
}

const allFilters: IssueFilters = { statuses: [], severities: [], impactTags: [] };

function sourceData(): VisibleFindingSourceData {
  return {
    repositoryUrl,
    commitSha,
    evidence: normalizedFindingEvidenceStructuralSchema.parse({
      fingerprint: "fingerprint",
      sarif: { version: "2.1.0", marker: "finding" },
      sarifHash: "b".repeat(64),
      issueMetadata: {
        ruleId: "rule-3",
        cwe: "CWE-95",
        title: "Issue 3",
        description: "Description.",
      },
      primaryLocation: location(1),
      trace: [
        { kind: "source", location: location(3), explanation: "Input." },
        { kind: "sink", location: location(1), explanation: "Same as primary." },
      ],
    }),
  };
}

describe("IssueService", () => {
  it("composes status, severity, and all impact-tag filters without changing unfiltered metadata", () => {
    const service = new IssueService(persistence());
    const result = service.list(1, 2, {
      statuses: ["new"],
      severities: ["critical"],
      impactTags: ["runtime", "integrity"],
    });
    expect(result.items.map(({ id }) => id)).toEqual([3]);
    expect(result.filteredCount).toBe(1);
    expect(result.counts).toEqual({ newCount: 2, openCount: 1 });
    expect(result.availableImpactTags).toEqual(["integrity", "runtime"]);
    expect(service.list(1, 2, allFilters).items.map(({ id }) => id)).toEqual([3, 6, 7]);
  });

  it("defaults to the lowest-ID finding, supports explicit selection, and emits an empty trace", () => {
    const service = new IssueService(persistence());
    const first = service.detail(1, 2, 3);
    expect(first.selectedFinding.id).toBe(4);
    expect(first.selectedFinding.trace).toEqual([]);
    expect(first.navigation).toEqual({ position: 1, count: 2, previousFindingId: null, nextFindingId: 5 });
    const second = service.detail(1, 2, 3, 5);
    expect(second.selectedFinding.id).toBe(5);
    expect(second.navigation).toEqual({ position: 2, count: 2, previousFindingId: 4, nextFindingId: null });
  });

  it("gates non-completed scans and hides cross-owner or non-TP direct lookups", () => {
    const incomplete = persistence({
      getScanResource: () => ({
        scan: { id: 2, projectId: 1, createdAt, stage: "saving", commitSha, error: null },
        newCount: null,
        openCount: null,
      }),
    });
    expect(() => new IssueService(incomplete).list(1, 2, allFilters)).toThrow(
      new IssueServiceError("scan_not_completed"),
    );
    expect(() => new IssueService(persistence({ getVisibleIssue: () => null })).detail(1, 2, 99)).toThrow(
      new IssueServiceError("not_found"),
    );
    expect(() => new IssueService(persistence()).detail(1, 2, 3, 999)).toThrow(
      new IssueServiceError("not_found"),
    );
  });
});

class FakeCheckout implements SourceCheckout {
  readonly rootPath = "/private/source-path";
  readonly commitSha = commitSha;
  cleanupCalls = 0;
  cleanupFailure = false;

  async cleanup(): Promise<void> {
    this.cleanupCalls += 1;
    if (this.cleanupFailure) throw new Error("/private/cleanup-path");
  }
}

class FakeSource implements RepositorySourcePort {
  readonly checkout = new FakeCheckout();
  materialized: Array<{ repositoryUrl: string; sha: string; workspace: unknown }> = [];
  cleanupWorkspaceCalls = 0;
  resolveCalls = 0;
  headSha = "d".repeat(40);
  failLoad = false;

  async resolveDefaultCommit(): Promise<string> {
    this.resolveCalls += 1;
    return this.headSha;
  }
  async materializeCommit(repository: string, sha: string, workspace: unknown): Promise<SourceCheckout> {
    this.materialized.push({ repositoryUrl: repository, sha, workspace });
    return this.checkout;
  }
  async cleanupWorkspace(): Promise<void> { this.cleanupWorkspaceCalls += 1; }
  async buildRepositorySource(): Promise<string> { throw new Error("unused"); }
  async buildFindingSourceContext(): Promise<never> { throw new Error("unused"); }
  async loadFindingSourceExcerpts(checkout: SourceCheckout): Promise<readonly SourceExcerpt[]> {
    if (this.failLoad) throw new Error("/private/source-failure");
    return [
      { location: location(1), startLine: 1, lines: [checkout.commitSha === commitSha ? "old scanned content" : "new HEAD content"] },
      { location: location(3), startLine: 3, lines: ["source"] },
    ];
  }
}

describe("FindingSourceService", () => {
  it("uses only the persisted SHA and returns primary followed by every step in displayed trace order", async () => {
    const source = new FakeSource();
    const service = new FindingSourceService(persistence(), source);
    const result = await service.load(1, 2, 3, 4);
    expect(source.materialized).toEqual([{ repositoryUrl, sha: commitSha, workspace: { kind: "scan_source", scanId: 2 } }]);
    expect(source.cleanupWorkspaceCalls).toBe(0);
    expect(source.checkout.cleanupCalls).toBe(1);
    expect(result.excerpts.map(({ kind }) => kind)).toEqual(["primary", "source", "sink"]);
    expect(result.excerpts.map(({ excerpt }) => excerpt.location.line)).toEqual([1, 3, 1]);
    expect(result.excerpts[0]?.excerpt.lines).toEqual(["old scanned content"]);
    expect(result.excerpts[2]?.excerpt.lines).toEqual(["old scanned content"]);
    expect(source.resolveCalls).toBe(0);
  });

  it("keeps persisted detail available when source or cleanup fails and returns a sanitized error", async () => {
    const source = new FakeSource();
    source.failLoad = true;
    const issueService = new IssueService(persistence());
    const service = new FindingSourceService(persistence(), source);
    await expect(service.load(1, 2, 3, 4)).rejects.toEqual(new IssueServiceError("source_unavailable"));
    expect(source.checkout.cleanupCalls).toBe(1);
    expect(issueService.detail(1, 2, 3).selectedFinding.id).toBe(4);

    const cleanupSource = new FakeSource();
    cleanupSource.checkout.cleanupFailure = true;
    await expect(new FindingSourceService(persistence(), cleanupSource).load(1, 2, 3, 4))
      .rejects.toEqual(new IssueServiceError("source_unavailable"));
  });
});
