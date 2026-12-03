import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { afterEach, describe, expect, it } from "vitest";
import type {
  NormalizedFindingEvidence,
  ProjectSecurityModel,
  SourceContext,
  SourceExcerpt,
} from "../../shared/domain.js";
import type {
  RemediationOutput,
  RemediationRequest,
  TriageOutput,
  TriageRequest,
} from "../../shared/provider-contracts.js";
import { CodexAnalysisError } from "../adapters/codex/errors.js";
import { RepositorySourceError } from "../adapters/git/errors.js";
import { OpenGrepScannerError } from "../adapters/opengrep/errors.js";
import { normalizeScannerEvidence } from "../normalization.js";
import type {
  ClockPort,
  RemediationAnalyzerPort,
  RepositorySourcePort,
  ScannerPort,
  SourceCheckout,
  SourceWorkspaceOwner,
  TriageAnalyzerPort,
} from "../ports.js";
import { ScanService } from "../scans/scan-service.js";
import { ScanServiceError } from "../scans/errors.js";
import type { EvidenceProjection, ScanTransition } from "../store/contracts.js";
import { SqliteStateRepository } from "../store/state-repository.js";
import { ScanWorker, type ScanWorkerOptions, type ScanWorkerPersistence } from "./scan-worker.js";

const createdAt = "2026-12-02T12:00:00.000Z";
const firstSha = "a".repeat(40);
const secondSha = "b".repeat(40);
const directories: string[] = [];

const model: ProjectSecurityModel = {
  domains: [{ name: "Runtime", impactTags: ["runtime-integrity"] }],
  applicableCwes: ["CWE-95"],
  severityTaxonomy: {
    critical: "Complete compromise.",
    high: "Substantial impact.",
    medium: "Constrained impact.",
    low: "Limited impact.",
    info: "Hardening.",
  },
  assessmentRules: ["Dynamic code execution is critical."],
};

const metadata = {
  ruleId: "javascript.security.eval",
  cwe: "CWE-95",
  title: "Dynamic evaluation",
  description: "Untrusted input reaches eval.",
};

const severity = {
  level: "critical" as const,
  confidence: "high" as const,
  rationale: "Runtime compromise.",
  impact: "Runtime integrity compromise.",
  impactTags: ["runtime-integrity"],
};

function triage(verdict: "TP" | "FP" | "Uncertain" = "TP"): TriageOutput {
  const location = [{ file: "src/app.ts", line: 4, explanation: "Input reaches the sink." }];
  if (verdict === "FP") return {
    reachability: {
      verdict,
      confidence: "high",
      rationale: "The path is unreachable.",
      evidence: location,
      relevantCodeLocations: location,
      prerequisites: [],
    },
    severity: null,
  };
  if (verdict === "Uncertain") return {
    reachability: {
      verdict,
      confidence: "low",
      rationale: "Runtime wiring is unknown.",
      evidence: [],
      relevantCodeLocations: location,
      prerequisites: ["The route is registered."],
      uncertaintyOrMissingContext: "Runtime registration is missing.",
    },
    severity,
  };
  return {
    reachability: {
      verdict,
      confidence: "high",
      rationale: "The path is reachable.",
      evidence: location,
      relevantCodeLocations: location,
      prerequisites: ["Attacker controls input."],
    },
    severity,
  };
}

function remediation(outcome: "generated" | "uncertain" | "manual_required" = "generated"): RemediationOutput {
  const common = {
    remediationConfidence: "high" as const,
    remediationExplanation: "Replace dynamic evaluation.",
    limitations: [] as string[],
  };
  if (outcome === "manual_required") return {
    outcome,
    ...common,
    whyNotGenerated: "The surrounding API contract requires a product decision.",
  };
  const patch = {
    ...common,
    proposedDiff: "--- a/src/app.ts\n+++ b/src/app.ts\n@@ -4 +4 @@\n-eval(input)\n+parse(input)",
    whatChanged: "Removed eval.",
    howThisAddressesIssue: "Input is no longer executed.",
    validationRecommendations: ["Run parser tests."],
  };
  if (outcome === "uncertain") return {
    outcome,
    ...patch,
    uncertaintyOrMissingContext: "The parser API is not visible.",
  };
  return { outcome, ...patch };
}

function evidence(
  fingerprint: string,
  marker: string,
  line = 4,
  metadataValue = metadata,
): NormalizedFindingEvidence {
  const primaryLocation = { file: `src/${marker}.ts`, line };
  return normalizeScannerEvidence({
    fingerprint,
    sarif: { version: "2.1.0", runs: [], marker, projection: { primaryLocation, trace: [] } },
    issueMetadata: metadataValue,
    primaryLocation,
    trace: [],
  });
}

const projector = {
  project(sarif: Record<string, unknown>): EvidenceProjection {
    return (sarif.projection ?? {}) as EvidenceProjection;
  },
};

class FixedClock implements ClockPort {
  now(): Date {
    return new Date(createdAt);
  }
}

class FakeCheckout implements SourceCheckout {
  readonly rootPath = "/private/scan-checkout";
  cleanupCalls = 0;

  constructor(
    readonly commitSha: string,
    readonly workspace: SourceWorkspaceOwner,
    private readonly events: string[],
    private readonly cleanupAction?: (signal?: AbortSignal) => Promise<void> | void,
  ) {}

  async cleanup(signal?: AbortSignal): Promise<void> {
    this.cleanupCalls += 1;
    this.events.push("cleanup");
    await this.cleanupAction?.(signal);
    if (signal?.aborted === true) throw new RepositorySourceError("aborted");
  }
}

class FakeSource implements RepositorySourcePort {
  head = firstSha;
  resolveCalls = 0;
  materialized: string[] = [];
  workspaceCleanups: SourceWorkspaceOwner[] = [];
  contextCalls: NormalizedFindingEvidence[] = [];
  readonly checkouts: FakeCheckout[] = [];

  constructor(
    private readonly events: string[] = [],
    private readonly cleanupAction?: (signal?: AbortSignal) => Promise<void> | void,
    private readonly workspaceCleanupAction?: (signal?: AbortSignal) => Promise<void> | void,
  ) {}

  async resolveDefaultCommit(
    _repositoryUrl: string,
    _workspace: SourceWorkspaceOwner,
    signal?: AbortSignal,
  ): Promise<string> {
    if (signal?.aborted === true) throw new RepositorySourceError("aborted");
    this.resolveCalls += 1;
    this.events.push("resolve");
    return this.head;
  }

  async materializeCommit(
    _repositoryUrl: string,
    sha: string,
    workspace: SourceWorkspaceOwner,
    signal?: AbortSignal,
  ): Promise<SourceCheckout> {
    if (signal?.aborted === true) throw new RepositorySourceError("aborted");
    this.events.push(`materialize:${sha}`);
    this.materialized.push(sha);
    const checkout = new FakeCheckout(sha, workspace, this.events, this.cleanupAction);
    this.checkouts.push(checkout);
    return checkout;
  }

  async cleanupWorkspace(workspace: SourceWorkspaceOwner, signal?: AbortSignal): Promise<void> {
    this.workspaceCleanups.push(workspace);
    this.events.push(`workspace-cleanup:${workspace.kind}`);
    await this.workspaceCleanupAction?.(signal);
    if (signal?.aborted === true) throw new RepositorySourceError("aborted");
    for (const checkout of this.checkouts) {
      if (
        checkout.cleanupCalls === 0
        && JSON.stringify(checkout.workspace) === JSON.stringify(workspace)
      ) {
        await checkout.cleanup(signal);
      }
    }
  }

  buildRepositorySource(checkout: SourceCheckout): Promise<string> {
    if (checkout instanceof FakeCheckout && checkout.cleanupCalls > 0) {
      return Promise.reject(new RepositorySourceError("invalid_source"));
    }
    return Promise.resolve("not used by scans");
  }

  async buildFindingSourceContext(
    _checkout: SourceCheckout,
    finding: NormalizedFindingEvidence,
    signal?: AbortSignal,
  ): Promise<SourceContext> {
    if (signal?.aborted === true) throw new RepositorySourceError("aborted");
    this.contextCalls.push(finding);
    return { excerpts: [this.excerpt(finding)] };
  }

  loadFindingSourceExcerpts(
    _checkout: SourceCheckout,
    finding: NormalizedFindingEvidence,
    signal?: AbortSignal,
  ): Promise<readonly SourceExcerpt[]> {
    if (signal?.aborted === true) return Promise.reject(new RepositorySourceError("aborted"));
    return Promise.resolve([this.excerpt(finding)]);
  }

  private excerpt(finding: NormalizedFindingEvidence): SourceExcerpt {
    return {
      location: finding.primaryLocation,
      startLine: finding.primaryLocation.line,
      lines: [`safe source for ${String(finding.sarif.marker)}`],
    };
  }
}

type ScannerOutcome = readonly NormalizedFindingEvidence[] | Error;

class FakeScanner implements ScannerPort {
  calls = 0;

  constructor(private readonly outcomes: ScannerOutcome[], private readonly events: string[] = []) {}

  scan(_checkout: SourceCheckout, signal?: AbortSignal): Promise<readonly NormalizedFindingEvidence[]> {
    this.calls += 1;
    this.events.push("scan");
    if (signal?.aborted === true) return Promise.reject(new OpenGrepScannerError("aborted"));
    const outcome = this.outcomes.shift();
    if (outcome === undefined) return Promise.reject(new Error("Unexpected scanner call"));
    return outcome instanceof Error ? Promise.reject(outcome) : Promise.resolve(outcome);
  }
}

class FakeTriage implements TriageAnalyzerPort {
  readonly requests: TriageRequest[] = [];
  readonly checkouts: SourceCheckout[] = [];
  active = 0;
  maximumActive = 0;

  constructor(
    private readonly callback: (
      request: TriageRequest,
      signal: AbortSignal | undefined,
      call: number,
    ) => TriageOutput | Promise<TriageOutput> = () => triage(),
  ) {}

  async analyze(
    request: TriageRequest,
    checkout: SourceCheckout,
    signal?: AbortSignal,
  ): Promise<TriageOutput> {
    this.requests.push(request);
    this.checkouts.push(checkout);
    this.active += 1;
    this.maximumActive = Math.max(this.maximumActive, this.active);
    try {
      return await this.callback(request, signal, this.requests.length);
    } finally {
      this.active -= 1;
    }
  }
}

class FakeRemediation implements RemediationAnalyzerPort {
  readonly requests: RemediationRequest[] = [];
  active = 0;
  maximumActive = 0;

  constructor(
    private readonly callback: (
      request: RemediationRequest,
      signal: AbortSignal | undefined,
      call: number,
    ) => RemediationOutput | Promise<RemediationOutput> = () => remediation(),
  ) {}

  async analyze(
    request: RemediationRequest,
    _checkout: SourceCheckout,
    signal?: AbortSignal,
  ): Promise<RemediationOutput> {
    this.requests.push(request);
    this.active += 1;
    this.maximumActive = Math.max(this.maximumActive, this.active);
    try {
      return await this.callback(request, signal, this.requests.length);
    } finally {
      this.active -= 1;
    }
  }
}

class RecordingPersistence implements ScanWorkerPersistence {
  readonly stages: string[] = [];

  constructor(
    readonly repository: SqliteStateRepository,
    private readonly events: string[] = [],
  ) {}

  advanceScan(id: number, transition: ScanTransition) {
    this.stages.push(transition.nextStage);
    this.events.push(`stage:${transition.nextStage}`);
    return this.repository.advanceScan(id, transition);
  }

  classifyScan(...args: Parameters<SqliteStateRepository["classifyScan"]>) {
    this.events.push("classify");
    return this.repository.classifyScan(...args);
  }

  failScan(...args: Parameters<SqliteStateRepository["failScan"]>) {
    this.stages.push("failed");
    this.events.push("stage:failed");
    return this.repository.failScan(...args);
  }

  getProject(...args: Parameters<SqliteStateRepository["getProject"]>) {
    return this.repository.getProject(...args);
  }

  getScan(...args: Parameters<SqliteStateRepository["getScan"]>) {
    return this.repository.getScan(...args);
  }

  listProjects() {
    return this.repository.listProjects();
  }

  listRecoverableScans() {
    return this.repository.listRecoverableScans();
  }

  listScans(...args: Parameters<SqliteStateRepository["listScans"]>) {
    return this.repository.listScans(...args);
  }

  publishScan(...args: Parameters<SqliteStateRepository["publishScan"]>) {
    this.events.push("publish");
    const scan = this.repository.publishScan(...args);
    this.stages.push("completed");
    this.events.push("stage:completed");
    return scan;
  }
}

class PostCommitThrowPersistence extends RecordingPersistence {
  override publishScan(...args: Parameters<SqliteStateRepository["publishScan"]>): never {
    super.publishScan(...args);
    throw new Error("simulated lost publication acknowledgement");
  }
}

interface Fixture {
  path: string;
  repository: SqliteStateRepository;
}

async function fixture(
  options: ConstructorParameters<typeof SqliteStateRepository>[1] = {},
): Promise<Fixture> {
  const root = await mkdtemp(join(tmpdir(), "oms-scan-worker-"));
  directories.push(root);
  const path = join(root, "state.sqlite");
  const repository = new SqliteStateRepository(path, { evidenceProjector: projector, ...options });
  await repository.open();
  return { path, repository };
}

async function completedProject(repository: SqliteStateRepository, suffix: string) {
  const project = await repository.createProject({
    name: `Project ${suffix}`,
    repositoryUrl: `https://github.com/example/${suffix}`,
    createdAt,
  });
  repository.advanceProject(project.id, { expectedStage: "queued", nextStage: "downloading" });
  repository.advanceProject(project.id, { expectedStage: "downloading", nextStage: "identifying_security_model" });
  repository.advanceProject(project.id, {
    expectedStage: "identifying_security_model",
    nextStage: "saving",
    securityModel: model,
  });
  return repository.advanceProject(project.id, { expectedStage: "saving", nextStage: "completed" });
}

type RecoverableStage =
  | "queued"
  | "downloading"
  | "scanning"
  | "uploading_findings"
  | "importing_project_data"
  | "triaging"
  | "saving_triage_results"
  | "remediating"
  | "saving";

async function scanAtStage(
  repository: SqliteStateRepository,
  projectId: number,
  target: RecoverableStage,
) {
  let scan = await repository.createScan({ projectId, createdAt });
  if (target === "queued") return scan;
  scan = repository.advanceScan(scan.id, { expectedStage: "queued", nextStage: "downloading" });
  if (target === "downloading") return scan;
  scan = repository.advanceScan(scan.id, {
    expectedStage: "downloading",
    nextStage: "scanning",
    commitSha: firstSha,
  });
  if (target === "scanning") return scan;
  scan = repository.advanceScan(scan.id, { expectedStage: "scanning", nextStage: "uploading_findings" });
  if (target === "uploading_findings") return scan;
  scan = repository.advanceScan(scan.id, {
    expectedStage: "uploading_findings",
    nextStage: "importing_project_data",
  });
  if (target === "importing_project_data") return scan;
  scan = repository.advanceScan(scan.id, {
    expectedStage: "importing_project_data",
    nextStage: "triaging",
  });
  if (target === "triaging") return scan;
  scan = repository.advanceScan(scan.id, {
    expectedStage: "triaging",
    nextStage: "saving_triage_results",
  });
  if (target === "saving_triage_results") return scan;
  scan = repository.advanceScan(scan.id, {
    expectedStage: "saving_triage_results",
    nextStage: "remediating",
  });
  if (target === "remediating") return scan;
  return repository.advanceScan(scan.id, { expectedStage: "remediating", nextStage: "saving" });
}

function graphCounts(path: string) {
  const database = new DatabaseSync(path);
  const result = Object.fromEntries([
    "issues",
    "findings",
    "scan_findings",
    "triage_results",
    "remediation_results",
  ].map((table) => [
    table,
    (database.prepare(`SELECT count(*) AS count FROM ${table}`).get() as { count: number }).count,
  ]));
  database.close();
  return result;
}

function makeWorker(
  persistence: ScanWorkerPersistence,
  source: RepositorySourcePort,
  scanner: ScannerPort,
  triageAnalyzer: TriageAnalyzerPort = new FakeTriage(),
  remediationAnalyzer: RemediationAnalyzerPort = new FakeRemediation(),
  overrides: Partial<ScanWorkerOptions> = {},
) {
  return new ScanWorker({
    persistence,
    repositorySource: source,
    scanner,
    triageAnalyzer,
    remediationAnalyzer,
    clock: new FixedClock(),
    jobTimeoutMs: 5_000,
    maxPromptBytes: 1_000_000,
    ...overrides,
  });
}

async function run(worker: ScanWorker): Promise<void> {
  worker.start();
  await worker.drain();
  await worker.stop();
}

async function waitFor(predicate: () => boolean, timeoutMs = 2_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() >= deadline) throw new Error("condition timed out");
    await new Promise((resolve) => setTimeout(resolve, 2));
  }
}

afterEach(async () => {
  await Promise.all(directories.splice(0).map((directory) => rm(directory, { recursive: true, force: true })));
});

describe("ScanService durable creation", () => {
  it("accepts only completed projects, persists before notifying, and survives a missed wake", async () => {
    const { repository } = await fixture();
    const incomplete = await repository.createProject({
      name: "Incomplete",
      repositoryUrl: "https://github.com/example/incomplete",
      createdAt,
    });
    let notifications = 0;
    const service = new ScanService(repository, {
      notify() {
        notifications += 1;
        expect(repository.listRecoverableScans()).toHaveLength(1);
        throw new Error("private scheduler failure");
      },
    }, new FixedClock());

    await expect(service.create(incomplete.id)).rejects.toEqual(new ScanServiceError("invalid_state"));
    const project = await completedProject(repository, "service");
    const resource = await service.create(project.id);

    expect(notifications).toBe(1);
    expect(resource).toMatchObject({ scan: { projectId: project.id, stage: "queued" }, newCount: null, openCount: null });
    expect(service.get(project.id, resource.scan.id)).toEqual(resource);
    expect(service.list(project.id)).toEqual([resource]);
    await expect(service.create(0)).rejects.toEqual(new ScanServiceError("invalid_request"));
    await expect(service.create(project.id + 999)).rejects.toEqual(new ScanServiceError("not_found"));
    expect(() => service.get(project.id, 0)).toThrow(new ScanServiceError("invalid_request"));
    await repository.close();
  });
});

describe("ScanWorker lifecycle and publication", () => {
  it("rejects readiness without an unhandled rejection when stopped before discovery", async () => {
    const { repository } = await fixture();
    const worker = makeWorker(repository, new FakeSource(), new FakeScanner([]));
    worker.start();
    const readiness = worker.ready();
    await worker.stop();
    await expect(readiness).rejects.toThrow();
    await repository.close();
  });

  it("rejects readiness when startup scavenging cannot inspect durable state", async () => {
    const { repository } = await fixture();
    const persistence = new Proxy(repository as unknown as ScanWorkerPersistence, {
      get(target, property, receiver) {
        if (property === "listProjects") return () => { throw new Error("durable discovery failed"); };
        const value = Reflect.get(target, property, receiver) as unknown;
        return typeof value === "function" ? (...args: unknown[]) => Reflect.apply(value, repository, args) : value;
      },
    });
    const worker = makeWorker(persistence, new FakeSource(), new FakeScanner([]));
    worker.start();
    await expect(worker.ready()).rejects.toThrow();
    await worker.stop();
    await repository.close();
  });

  it("performs no persistence access after a forced stop even if scanning resolves late", async () => {
    const { repository } = await fixture();
    const project = await completedProject(repository, "forced-persistence-fence");
    await repository.createScan({ projectId: project.id, createdAt });
    let closed = false;
    let accessAfterClose = 0;
    const persistence = new Proxy(new RecordingPersistence(repository), {
      get(target, property, receiver) {
        const value = Reflect.get(target, property, receiver) as unknown;
        if (typeof value !== "function") return value;
        return (...args: unknown[]) => {
          if (closed) accessAfterClose += 1;
          return Reflect.apply(value, target, args);
        };
      },
    });
    let release!: () => void;
    let enter!: () => void;
    const gate = new Promise<void>((resolve) => { release = resolve; });
    const entered = new Promise<void>((resolve) => { enter = resolve; });
    const scanner: ScannerPort = {
      async scan() {
        enter();
        await gate;
        return [];
      },
    };
    const worker = makeWorker(persistence, new FakeSource(), scanner);
    worker.start();
    await worker.ready();
    await entered;
    worker.forceStop();
    closed = true;
    await repository.close();
    release();
    await worker.stop();
    expect(accessAfterClose).toBe(0);
  });

  it("runs exact stages, tools serially, exact cleanup before atomic completion, and supports zero results", async () => {
    const { path, repository } = await fixture();
    const project = await completedProject(repository, "lifecycle");
    const one = await repository.createScan({ projectId: project.id, createdAt });
    const two = await repository.createScan({ projectId: project.id, createdAt });
    const events: string[] = [];
    const persistence = new RecordingPersistence(repository);
    const source = new FakeSource(events);
    const scanner = new FakeScanner([[], []], events);

    await run(makeWorker(persistence, source, scanner));

    expect(persistence.stages).toEqual([
      "downloading", "scanning", "uploading_findings", "importing_project_data", "triaging",
      "saving_triage_results", "remediating", "saving", "completed",
      "downloading", "scanning", "uploading_findings", "importing_project_data", "triaging",
      "saving_triage_results", "remediating", "saving", "completed",
    ]);
    expect(scanner.calls).toBe(2);
    expect(source.checkouts.every(({ cleanupCalls }) => cleanupCalls === 1)).toBe(true);
    expect(events.lastIndexOf("cleanup")).toBeGreaterThan(events.lastIndexOf("scan"));
    expect(repository.getScan(project.id, one.id)?.stage).toBe("completed");
    expect(repository.getScan(project.id, two.id)?.stage).toBe("completed");
    expect(graphCounts(path)).toEqual({
      issues: 0,
      findings: 0,
      scan_findings: 0,
      triage_results: 0,
      remediation_results: 0,
    });
    await repository.close();
  });

  it("emits one exact stage/tool/analysis/cleanup/publication order for the complete job", async () => {
    const { repository } = await fixture();
    const project = await completedProject(repository, "exact-order");
    await repository.createScan({ projectId: project.id, createdAt });
    const events: string[] = [];
    const aOne = evidence("a-issue", "a-one");
    const aTwo = evidence("a-issue", "a-two");
    const bOne = evidence("b-issue", "b-one");
    const persistence = new RecordingPersistence(repository, events);
    const triageAnalyzer = new FakeTriage((request) => {
      events.push(`triage:${String(request.issueFindingsSarif[0]?.marker)}`);
      return triage();
    });
    const remediationAnalyzer = new FakeRemediation((request) => {
      events.push(`remediation:${String(request.findingSarif.marker)}`);
      return remediation();
    });

    await run(makeWorker(
      persistence,
      new FakeSource(events),
      new FakeScanner([[bOne, aTwo, aOne]], events),
      triageAnalyzer,
      remediationAnalyzer,
    ));

    const orderedA = [aOne, aTwo].sort((left, right) =>
      left.sarifHash < right.sarifHash ? -1 : left.sarifHash > right.sarifHash ? 1 : 0);
    expect(events).toEqual([
      "workspace-cleanup:scan_processing",
      "stage:downloading",
      "resolve",
      "stage:scanning",
      `materialize:${firstSha}`,
      "scan",
      "stage:uploading_findings",
      "classify",
      "stage:importing_project_data",
      "stage:triaging",
      `triage:${String(orderedA[0]?.sarif.marker)}`,
      "triage:b-one",
      "stage:saving_triage_results",
      "stage:remediating",
      ...orderedA.map((item) => `remediation:${String(item.sarif.marker)}`),
      "remediation:b-one",
      "stage:saving",
      "cleanup",
      "publish",
      "stage:completed",
    ]);
    await repository.close();
  });

  it("triages all first-seen evidence once and remediates each deduplicated new TP finding serially", async () => {
    const { repository } = await fixture();
    const project = await completedProject(repository, "first-seen");
    const scan = await repository.createScan({ projectId: project.id, createdAt });
    const a = evidence("issue", "a", 3);
    const b = evidence("issue", "b", 8);
    const source = new FakeSource();
    const triageAnalyzer = new FakeTriage();
    const remediationAnalyzer = new FakeRemediation();

    await run(makeWorker(
      repository,
      source,
      new FakeScanner([[b, a, a]]),
      triageAnalyzer,
      remediationAnalyzer,
    ));

    expect(triageAnalyzer.requests).toHaveLength(1);
    expect(triageAnalyzer.requests[0]?.issueFindingsSarif.map((item) => item.marker)).toEqual(
      [a, b].sort((left, right) => left.sarifHash.localeCompare(right.sarifHash)).map((item) => item.sarif.marker),
    );
    expect("issueSourceContext" in (triageAnalyzer.requests[0] ?? {})).toBe(false);
    expect(remediationAnalyzer.requests).toHaveLength(2);
    expect(triageAnalyzer.maximumActive).toBe(1);
    expect(remediationAnalyzer.maximumActive).toBe(1);
    expect(repository.getScan(project.id, scan.id)?.stage).toBe("completed");
    expect(repository.listVisibleIssues(project.id, scan.id).items).toHaveLength(1);
    await repository.close();
  });

  it("reuses triage/findings, remediates only changed evidence, and treats repeated same-SHA scans idempotently", async () => {
    const { path, repository } = await fixture();
    const project = await completedProject(repository, "later");
    const original = evidence("known", "original");
    const changed = evidence("known", "changed", 7);
    const newIssue = evidence("new", "new");
    const triageAnalyzer = new FakeTriage();
    const remediationAnalyzer = new FakeRemediation();
    const source = new FakeSource();
    const scanner = new FakeScanner([
      [original],
      [newIssue, changed, original],
      [original, changed, newIssue],
    ]);

    for (let index = 0; index < 3; index += 1) {
      await repository.createScan({ projectId: project.id, createdAt });
      await run(makeWorker(repository, source, scanner, triageAnalyzer, remediationAnalyzer));
    }

    expect(triageAnalyzer.requests).toHaveLength(2);
    expect(remediationAnalyzer.requests).toHaveLength(3);
    expect(repository.listScans(project.id).every(({ stage, commitSha }) => stage === "completed" && commitSha === firstSha)).toBe(true);
    expect(graphCounts(path)).toEqual({
      issues: 2,
      findings: 3,
      scan_findings: 7,
      triage_results: 2,
      remediation_results: 3,
    });
    await repository.close();
  });

  it("persists FP and Uncertain issues without remediation and never retriages them", async () => {
    const { path, repository } = await fixture();
    const project = await completedProject(repository, "hidden");
    const fpOne = evidence("fp", "fp-one");
    const uncertainOne = evidence("uncertain", "uncertain-one");
    const fpTwo = evidence("fp", "fp-two");
    const uncertainTwo = evidence("uncertain", "uncertain-two");
    const triageAnalyzer = new FakeTriage((request) =>
      triage(request.issueFindingsSarif[0]?.marker === "fp-one" ? "FP" : "Uncertain"));
    const remediationAnalyzer = new FakeRemediation();
    const scanner = new FakeScanner([[fpOne, uncertainOne], [fpTwo, uncertainTwo]]);

    for (let index = 0; index < 2; index += 1) {
      await repository.createScan({ projectId: project.id, createdAt });
      await run(makeWorker(repository, new FakeSource(), scanner, triageAnalyzer, remediationAnalyzer));
    }

    expect(triageAnalyzer.requests).toHaveLength(2);
    expect(remediationAnalyzer.requests).toHaveLength(0);
    expect(graphCounts(path)).toEqual({
      issues: 2,
      findings: 4,
      scan_findings: 4,
      triage_results: 2,
      remediation_results: 0,
    });
    expect(repository.listVisibleIssues(project.id, repository.listScans(project.id)[1]!.id).items).toHaveLength(0);
    await repository.close();
  });

  it("accepts generated, uncertain, and manual-required remediation without applying a diff", async () => {
    const { path, repository } = await fixture();
    const project = await completedProject(repository, "outcomes");
    const scan = await repository.createScan({ projectId: project.id, createdAt });
    const outcomes = ["generated", "uncertain", "manual_required"] as const;
    const remediationAnalyzer = new FakeRemediation((_request, _signal, call) => remediation(outcomes[call - 1]!));

    await run(makeWorker(
      repository,
      new FakeSource(),
      new FakeScanner([[evidence("a", "a"), evidence("b", "b"), evidence("c", "c")]]),
      new FakeTriage(),
      remediationAnalyzer,
    ));

    expect(repository.getScan(project.id, scan.id)?.stage).toBe("completed");
    expect(graphCounts(path).remediation_results).toBe(3);
    expect(remediationAnalyzer.requests).toHaveLength(3);
    await repository.close();
  });

  it("recovers every nonterminal stage by rebuilding once and never resolves a persisted SHA again", async () => {
    const stages: RecoverableStage[] = [
      "queued",
      "downloading",
      "scanning",
      "uploading_findings",
      "importing_project_data",
      "triaging",
      "saving_triage_results",
      "remediating",
      "saving",
    ];
    for (const stage of stages) {
      const { repository } = await fixture();
      const project = await completedProject(repository, `recover-${stage.replaceAll("_", "-")}`);
      const scan = await scanAtStage(repository, project.id, stage);
      const source = new FakeSource();
      source.head = secondSha;
      const scanner = new FakeScanner([[evidence(`issue-${stage}`, `finding-${stage}`)]]);

      await run(makeWorker(repository, source, scanner));

      const resolvedDuringRecovery = stage === "queued" || stage === "downloading";
      expect(source.resolveCalls).toBe(resolvedDuringRecovery ? 1 : 0);
      expect(source.materialized).toEqual([resolvedDuringRecovery ? secondSha : firstSha]);
      expect(scanner.calls).toBe(1);
      expect(repository.getScan(project.id, scan.id)).toMatchObject({
        stage: "completed",
        commitSha: resolvedDuringRecovery ? secondSha : firstSha,
      });
      await repository.close();
    }
  });

  it.each(["scanner", "triage", "remediation"] as const)(
    "fails the scan and publishes no graph when %s fails",
    async (failurePoint) => {
      const { path, repository } = await fixture();
      const project = await completedProject(repository, `failure-${failurePoint}`);
      const scan = await repository.createScan({ projectId: project.id, createdAt });
      const scanner = new FakeScanner(failurePoint === "scanner"
        ? [new OpenGrepScannerError("invalid_sarif")]
        : [[evidence("issue", "finding")]]);
      const triageAnalyzer = new FakeTriage(() => {
        if (failurePoint === "triage") throw new CodexAnalysisError("analysis_failed");
        return triage();
      });
      const remediationAnalyzer = new FakeRemediation(() => {
        if (failurePoint === "remediation") throw new CodexAnalysisError("analysis_failed");
        return remediation();
      });

      await run(makeWorker(repository, new FakeSource(), scanner, triageAnalyzer, remediationAnalyzer));

      expect(repository.getScan(project.id, scan.id)).toMatchObject({
        stage: "failed",
        error: "Analysis returned invalid output.",
      });
      expect(graphCounts(path)).toEqual({
        issues: 0,
        findings: 0,
        scan_findings: 0,
        triage_results: 0,
        remediation_results: 0,
      });
      await repository.close();
    },
  );

  it.each(["hash", "metadata"] as const)(
    "maps hostile normalized evidence %s conflicts to invalid output and publishes no graph",
    async (failureKind) => {
      const { path, repository } = await fixture();
      const project = await completedProject(repository, `evidence-${failureKind}`);
      const scan = await repository.createScan({ projectId: project.id, createdAt });
      const one = evidence("issue", "one");
      const batch = failureKind === "hash"
        ? [{ ...one, sarifHash: "0".repeat(64) } as NormalizedFindingEvidence]
        : [one, evidence("issue", "two", 5, { ...metadata, title: "Conflicting title" })];

      await run(makeWorker(repository, new FakeSource(), new FakeScanner([batch])));

      expect(repository.getScan(project.id, scan.id)).toMatchObject({
        stage: "failed",
        error: "Analysis returned invalid output.",
      });
      expect(graphCounts(path)).toEqual({
        issues: 0,
        findings: 0,
        scan_findings: 0,
        triage_results: 0,
        remediation_results: 0,
      });
      await repository.close();
    },
  );

  it("classifies a corrupt published graph as internal rather than hostile scanner output", async () => {
    const { path, repository } = await fixture();
    const project = await completedProject(repository, "corrupt-graph");
    const item = evidence("issue", "finding");
    await repository.createScan({ projectId: project.id, createdAt });
    await run(makeWorker(repository, new FakeSource(), new FakeScanner([[item]])));

    const database = new DatabaseSync(path);
    database.exec("DROP TRIGGER triage_results_immutable");
    database.exec("PRAGMA ignore_check_constraints = ON");
    database.prepare("UPDATE triage_results SET result = '{}'").run();
    database.close();

    const second = await repository.createScan({ projectId: project.id, createdAt });
    await run(makeWorker(repository, new FakeSource(), new FakeScanner([[item]])));

    expect(repository.getScan(project.id, second.id)).toMatchObject({
      stage: "failed",
      error: "Internal processing failed.",
    });
    expect(graphCounts(path)).toEqual({
      issues: 1,
      findings: 1,
      scan_findings: 1,
      triage_results: 1,
      remediation_results: 1,
    });
    await repository.close();
  });

  it.each(["issue", "finding", "registration", "triage", "remediation", "complete"] as const)(
    "rolls back every graph row when publication crashes after %s",
    async (crashStep) => {
      let crashed = false;
      const { path, repository } = await fixture({
        publicationObserver: {
          after(step) {
            if (!crashed && step === crashStep) {
              crashed = true;
              throw new Error("simulated process crash");
            }
          },
        },
      });
      const project = await completedProject(repository, `publish-${crashStep}`);
      const scan = await repository.createScan({ projectId: project.id, createdAt });

      await run(makeWorker(
        repository,
        new FakeSource(),
        new FakeScanner([[evidence("issue", "finding")]]),
      ));

      expect(crashed).toBe(true);
      expect(repository.getScan(project.id, scan.id)).toMatchObject({ stage: "failed" });
      expect(graphCounts(path)).toEqual({
        issues: 0,
        findings: 0,
        scan_findings: 0,
        triage_results: 0,
        remediation_results: 0,
      });
      await repository.close();
    },
  );

  it("treats a post-commit throw as completed and never reruns or duplicates publication", async () => {
    const { path, repository } = await fixture();
    const project = await completedProject(repository, "post-commit-throw");
    const scan = await repository.createScan({ projectId: project.id, createdAt });
    const source = new FakeSource();
    const scanner = new FakeScanner([[evidence("issue", "finding")]]);

    await run(makeWorker(new PostCommitThrowPersistence(repository), source, scanner));

    expect(repository.getScan(project.id, scan.id)?.stage).toBe("completed");
    expect(graphCounts(path)).toEqual({
      issues: 1,
      findings: 1,
      scan_findings: 1,
      triage_results: 1,
      remediation_results: 1,
    });

    const restartScanner = new FakeScanner([]);
    await run(makeWorker(repository, new FakeSource(), restartScanner));
    expect(restartScanner.calls).toBe(0);
    expect(graphCounts(path)).toEqual({
      issues: 1,
      findings: 1,
      scan_findings: 1,
      triage_results: 1,
      remediation_results: 1,
    });
    await repository.close();
  });

  it("treats evidence from a failed scan as new in the next successful scan", async () => {
    const { path, repository } = await fixture();
    const project = await completedProject(repository, "failed-then-success");
    const item = evidence("issue", "same-evidence");
    const triageAnalyzer = new FakeTriage((_request, _signal, call) => {
      if (call === 1) throw new CodexAnalysisError("analysis_failed");
      return triage();
    });
    const scanner = new FakeScanner([[item], [item]]);
    const first = await repository.createScan({ projectId: project.id, createdAt });
    await run(makeWorker(repository, new FakeSource(), scanner, triageAnalyzer));
    const second = await repository.createScan({ projectId: project.id, createdAt });
    await run(makeWorker(repository, new FakeSource(), scanner, triageAnalyzer));

    expect(repository.getScan(project.id, first.id)?.stage).toBe("failed");
    expect(repository.getScan(project.id, second.id)?.stage).toBe("completed");
    expect(triageAnalyzer.requests).toHaveLength(2);
    expect(graphCounts(path)).toEqual({
      issues: 1,
      findings: 1,
      scan_findings: 1,
      triage_results: 1,
      remediation_results: 1,
    });
    await repository.close();
  });

  it("requires successful exact-handle cleanup before publication", async () => {
    const { path, repository } = await fixture();
    const project = await completedProject(repository, "cleanup-failure");
    const scan = await repository.createScan({ projectId: project.id, createdAt });
    const source = new FakeSource([], () => {
      throw new RepositorySourceError("cleanup_failed");
    });

    await run(makeWorker(repository, source, new FakeScanner([[evidence("issue", "finding")]])));

    expect(source.checkouts[0]?.cleanupCalls).toBe(1);
    expect(repository.getScan(project.id, scan.id)).toMatchObject({
      stage: "failed",
      error: "Repository access failed.",
    });
    expect(graphCounts(path).issues).toBe(0);
    await repository.close();
  });

  it("applies one deadline through analysis and cleanup, without hanging drain", async () => {
    for (const point of ["analysis", "cleanup"] as const) {
      const { path, repository } = await fixture();
      const project = await completedProject(repository, `timeout-${point}`);
      const scan = await repository.createScan({ projectId: project.id, createdAt });
      const source = new FakeSource([], point === "cleanup" ? () => new Promise<void>(() => undefined) : undefined);
      const triageAnalyzer = new FakeTriage((_request, signal) => point === "analysis"
        ? new Promise((_resolve, reject) => {
          signal?.addEventListener("abort", () => reject(new CodexAnalysisError("aborted")), { once: true });
        })
        : triage());
      const worker = makeWorker(
        repository,
        source,
        new FakeScanner([[evidence("issue", "finding")]]),
        triageAnalyzer,
        new FakeRemediation(),
        { jobTimeoutMs: 20 },
      );

      await expect(Promise.race([
        run(worker).then(() => "drained"),
        new Promise<string>((resolve) => setTimeout(() => resolve("blocked"), 500)),
      ])).resolves.toBe("drained");
      expect(repository.getScan(project.id, scan.id)).toMatchObject({
        stage: "failed",
        error: "Processing timed out.",
      });
      expect(source.checkouts[0]?.cleanupCalls).toBe(1);
      expect(graphCounts(path).issues).toBe(0);
      await repository.close();
    }
  });

  it("rejects an aggregate prompt overflow without invoking triage on a subset", async () => {
    const { path, repository } = await fixture();
    const project = await completedProject(repository, "prompt-bound");
    const scan = await repository.createScan({ projectId: project.id, createdAt });
    const triageAnalyzer = new FakeTriage();

    await run(makeWorker(
      repository,
      new FakeSource(),
      new FakeScanner([[evidence("issue", "one"), evidence("issue", "two")]]),
      triageAnalyzer,
      new FakeRemediation(),
      { maxPromptBytes: 1_000 },
    ));

    expect(triageAnalyzer.requests).toHaveLength(0);
    expect(repository.getScan(project.id, scan.id)).toMatchObject({
      stage: "failed",
      error: "Analysis returned invalid output.",
    });
    expect(graphCounts(path).issues).toBe(0);
    await repository.close();
  });

  it("does not lose a wake while a scan is active and keeps scanner/analyzers serial", async () => {
    const { repository } = await fixture();
    const project = await completedProject(repository, "wake-race");
    const first = await repository.createScan({ projectId: project.id, createdAt });
    let releaseFirst!: () => void;
    const gate = new Promise<void>((resolve) => { releaseFirst = resolve; });
    const triageAnalyzer = new FakeTriage(async (_request, _signal, call) => {
      if (call === 1) await gate;
      return triage();
    });
    const remediationAnalyzer = new FakeRemediation();
    const scanner = new FakeScanner([[evidence("first", "first")], [evidence("second", "second")]]);
    const worker = makeWorker(repository, new FakeSource(), scanner, triageAnalyzer, remediationAnalyzer);

    worker.start();
    await waitFor(() => triageAnalyzer.requests.length === 1);
    const service = new ScanService(repository, worker, new FixedClock());
    const second = await service.create(project.id);
    releaseFirst();
    await worker.drain();

    expect(repository.getScan(project.id, first.id)?.stage).toBe("completed");
    expect(repository.getScan(project.id, second.scan.id)?.stage).toBe("completed");
    expect(scanner.calls).toBe(2);
    expect(triageAnalyzer.maximumActive).toBe(1);
    expect(remediationAnalyzer.maximumActive).toBe(1);
    await worker.stop();
    await repository.close();
  });

  it("stop aborts active analysis, records interruption, and allows a clean restart", async () => {
    const { repository } = await fixture();
    const project = await completedProject(repository, "stop-restart");
    const first = await repository.createScan({ projectId: project.id, createdAt });
    const triageAnalyzer = new FakeTriage((_request, signal, call) => call === 1
      ? new Promise((_resolve, reject) => {
        signal?.addEventListener("abort", () => reject(new CodexAnalysisError("aborted")), { once: true });
      })
      : triage());
    const scanner = new FakeScanner([[evidence("first", "first")], [evidence("second", "second")]]);
    const worker = makeWorker(repository, new FakeSource(), scanner, triageAnalyzer);

    worker.start();
    worker.start();
    await waitFor(() => triageAnalyzer.requests.length === 1);
    await worker.stop();
    await worker.stop();
    expect(repository.getScan(project.id, first.id)).toMatchObject({
      stage: "failed",
      error: "Processing was interrupted.",
    });

    const second = await repository.createScan({ projectId: project.id, createdAt });
    worker.start();
    await worker.drain();
    expect(repository.getScan(project.id, second.id)?.stage).toBe("completed");
    await worker.stop();
    await repository.close();
  });

  it("skips completed and failed rows after a crash and scavenges their owner workspaces without rerunning tools", async () => {
    const { repository } = await fixture();
    const project = await completedProject(repository, "terminal");
    const completed = await repository.createScan({ projectId: project.id, createdAt });
    await run(makeWorker(
      repository,
      new FakeSource(),
      new FakeScanner([[evidence("complete", "complete")]]),
    ));
    const failed = await repository.createScan({ projectId: project.id, createdAt });
    repository.failScan(failed.id, "interrupted");
    const source = new FakeSource();
    const scanner = new FakeScanner([]);
    const sourceCheckout = await source.materializeCommit(
      project.repositoryUrl,
      firstSha,
      { kind: "scan_source", scanId: completed.id },
    );

    await run(makeWorker(repository, source, scanner));

    expect(scanner.calls).toBe(0);
    expect(repository.getScan(project.id, completed.id)?.stage).toBe("completed");
    expect(source.workspaceCleanups).toContainEqual({ kind: "scan_processing", scanId: completed.id });
    expect(source.workspaceCleanups).toContainEqual({ kind: "scan_processing", scanId: failed.id });
    await expect(source.buildRepositorySource(sourceCheckout)).resolves.toBe("not used by scans");
    expect((sourceCheckout as FakeCheckout).cleanupCalls).toBe(0);
    await repository.close();
  });
});
