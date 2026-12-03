import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmod, cp, mkdir, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";
import request from "supertest";
import { afterEach, describe, expect, it } from "vitest";
import {
  findingSourceResponseSchema,
  issueDetailResponseSchema,
  issuesResponseSchema,
  projectResourceSchema,
  scanResourceSchema,
} from "../../shared/api-contracts.js";
import type { NormalizedFindingEvidence, ScannerEvidenceInput } from "../../shared/domain.js";
import {
  CodexRemediationAdapter,
  CodexSecurityModelAdapter,
  CodexTriageAdapter,
} from "../adapters/codex/analysis-adapters.js";
import { CodexJsonRunner } from "../adapters/codex/codex-json-runner.js";
import { CodexRemediationRunner } from "../adapters/codex/codex-remediation-runner.js";
import { RepositorySourceError } from "../adapters/git/errors.js";
import { GitSourceAdapter } from "../adapters/git/git-source-adapter.js";
import { GitRemediationWorkspaceFactory } from "../adapters/git/remediation-workspace.js";
import { OpenGrepScannerError } from "../adapters/opengrep/errors.js";
import { createApp } from "../app.js";
import { IssueService } from "../issues/issue-service.js";
import { FindingSourceService } from "../issues/source-service.js";
import { normalizeScannerEvidence } from "../normalization.js";
import type {
  ClockPort,
  ProcessRequest,
  ProcessResult,
  ProcessRunnerPort,
  RepositorySourcePort,
  ScannerPort,
  SourceCheckout,
  SourceWorkspaceOwner,
} from "../ports.js";
import { NodeProcessRunner } from "../process/process-runner.js";
import { ProjectService } from "../projects/project-service.js";
import { ScanService } from "../scans/scan-service.js";
import { SqliteStateRepository } from "../store/state-repository.js";
import { ProjectOnboardingWorker } from "../workers/project-onboarding-worker.js";
import { ScanWorker } from "../workers/scan-worker.js";

const CANONICAL_URL = "https://github.com/example/oh-my-scan-e2e";
const TEST_ROOT = dirname(fileURLToPath(import.meta.url));
const CODEX_FIXTURE = resolve(TEST_ROOT, "fixtures/e2e-codex.js");
const TEST_PROJECT = resolve(TEST_ROOT, "../../../test-project");
const directories: string[] = [];

interface GitFixture {
  root: string;
  remote: string;
  work: string;
  gitTemporaryRoot: string;
  codexHome: string;
  codexTemporaryRoot: string;
  remediationTemporaryRoot: string;
  codexExecutable: string;
  databasePath: string;
  firstCommit: string;
  secondCommit: string;
  advanceRemote(): void;
}

interface GraphCounts {
  issues: number;
  findings: number;
  scan_findings: number;
  triage_results: number;
  remediation_results: number;
}

function runGit(cwd: string, args: readonly string[]): string {
  return execFileSync("git", args, {
    cwd,
    encoding: "utf8",
    env: {
      GIT_CONFIG_NOSYSTEM: "1",
      GIT_TERMINAL_PROMPT: "0",
      HOME: cwd,
      LANG: "C",
      LC_ALL: "C",
      PATH: process.env.PATH,
    },
    stdio: ["ignore", "pipe", "pipe"],
  }).trim();
}

async function createGitFixture(): Promise<GitFixture> {
  const root = await mkdtemp(join(tmpdir(), "oh-my-scan-e2e-"));
  directories.push(root);
  const remote = join(root, "remote.git");
  const work = join(root, "work");
  const gitTemporaryRoot = join(root, "git-temporary");
  const codexHome = join(root, "codex-home");
  const codexTemporaryRoot = join(root, "codex-temporary");
  const remediationTemporaryRoot = join(root, "remediation-temporary");
  const codexExecutable = join(root, "codex-fixture.js");
  const databasePath = join(root, "state", "state.sqlite");
  await Promise.all([
    mkdir(work),
    mkdir(gitTemporaryRoot),
    mkdir(codexHome),
    mkdir(codexTemporaryRoot),
    mkdir(remediationTemporaryRoot),
  ]);
  runGit(root, ["init", "--bare", remote]);
  runGit(remote, ["config", "uploadpack.allowFilter", "true"]);
  runGit(work, ["init", "--initial-branch=main"]);
  runGit(work, ["config", "user.email", "e2e@example.invalid"]);
  runGit(work, ["config", "user.name", "E2E Fixture"]);
  await mkdir(join(work, "src"));
  await cp(join(TEST_PROJECT, "src", "dynamic-evaluation.js"), join(work, "src", "dynamic-evaluation.js"));
  await cp(join(TEST_PROJECT, "README.md"), join(work, "README.md"));
  runGit(work, ["add", "."]);
  runGit(work, ["commit", "-m", "first scanner fixture"]);
  const firstCommit = runGit(work, ["rev-parse", "HEAD"]);
  runGit(work, ["remote", "add", "origin", remote]);
  runGit(work, ["push", "origin", `${firstCommit}:refs/heads/main`]);
  runGit(remote, ["symbolic-ref", "HEAD", "refs/heads/main"]);

  const firstSource = await readFile(join(work, "src", "dynamic-evaluation.js"), "utf8");
  await writeFile(
    join(work, "src", "dynamic-evaluation.js"),
    firstSource.replace("return eval(expression);", "return (0, eval)(expression);"),
    "utf8",
  );
  runGit(work, ["add", "."]);
  runGit(work, ["commit", "-m", "change scanner evidence without publishing head"]);
  const secondCommit = runGit(work, ["rev-parse", "HEAD"]);
  await cp(CODEX_FIXTURE, codexExecutable);
  await chmod(codexExecutable, 0o700);

  return {
    root,
    remote,
    work,
    gitTemporaryRoot,
    codexHome,
    codexTemporaryRoot,
    remediationTemporaryRoot,
    codexExecutable,
    databasePath,
    firstCommit,
    secondCommit,
    advanceRemote: () => {
      runGit(work, ["push", "origin", `${secondCommit}:refs/heads/main`]);
    },
  };
}

class LocalRemoteProcessRunner implements ProcessRunnerPort {
  private readonly delegate = new NodeProcessRunner();
  readonly requests: ProcessRequest[] = [];

  constructor(private readonly remote: string) {}

  run(requestInput: ProcessRequest): Promise<ProcessResult> {
    this.requests.push({ ...requestInput, args: [...requestInput.args] });
    const args = requestInput.args.map((argument) => {
      if (argument === CANONICAL_URL) return this.remote;
      if (argument === "protocol.file.allow=never") return "protocol.file.allow=always";
      return argument;
    });
    return this.delegate.run({ ...requestInput, args });
  }
}

class RecordingProcessRunner implements ProcessRunnerPort {
  private readonly delegate = new NodeProcessRunner();
  readonly requests: ProcessRequest[] = [];

  run(requestInput: ProcessRequest): Promise<ProcessResult> {
    this.requests.push({
      ...requestInput,
      args: [...requestInput.args],
      environment: { ...requestInput.environment },
    });
    return this.delegate.run(requestInput);
  }
}

class SwitchableSource implements RepositorySourcePort {
  resolveCalls = 0;
  failHttpSource = false;
  readonly checkoutObservations: Array<{
    workspace: SourceWorkspaceOwner;
    commitSha: string;
    before: string;
    beforeCleanup: string;
  }> = [];

  constructor(private readonly delegate: RepositorySourcePort) {}

  resolveDefaultCommit(repositoryUrl: string, workspace: SourceWorkspaceOwner, signal?: AbortSignal) {
    this.resolveCalls += 1;
    return this.delegate.resolveDefaultCommit(repositoryUrl, workspace, signal);
  }

  async materializeCommit(repositoryUrl: string, commitSha: string, workspace: SourceWorkspaceOwner, signal?: AbortSignal) {
    if (this.failHttpSource && workspace.kind === "scan_source") {
      throw new RepositorySourceError("unavailable");
    }
    const checkout = await this.delegate.materializeCommit(repositoryUrl, commitSha, workspace, signal);
    const before = await sourceTreeDigest(checkout.rootPath);
    const originalCleanup = checkout.cleanup.bind(checkout);
    checkout.cleanup = async (cleanupSignal?: AbortSignal) => {
      const beforeCleanup = await sourceTreeDigest(checkout.rootPath);
      this.checkoutObservations.push({ workspace, commitSha, before, beforeCleanup });
      await originalCleanup(cleanupSignal);
    };
    return checkout;
  }

  cleanupWorkspace(workspace: SourceWorkspaceOwner, signal?: AbortSignal) {
    return this.delegate.cleanupWorkspace(workspace, signal);
  }

  buildRepositorySource(checkout: SourceCheckout, signal?: AbortSignal) {
    return this.delegate.buildRepositorySource(checkout, signal);
  }

  buildFindingSourceContext(checkout: SourceCheckout, finding: NormalizedFindingEvidence, signal?: AbortSignal) {
    return this.delegate.buildFindingSourceContext(checkout, finding, signal);
  }

  loadFindingSourceExcerpts(checkout: SourceCheckout, finding: NormalizedFindingEvidence, signal?: AbortSignal) {
    return this.delegate.loadFindingSourceExcerpts(checkout, finding, signal);
  }
}

async function sourceTreeDigest(root: string): Promise<string> {
  const hash = createHash("sha256");
  const visit = async (directory: string, prefix: string): Promise<void> => {
    const entries = await readdir(directory, { withFileTypes: true });
    entries.sort((left, right) => left.name.localeCompare(right.name));
    for (const entry of entries) {
      const path = prefix === "" ? entry.name : `${prefix}/${entry.name}`;
      hash.update(path).update("\0");
      if (entry.isDirectory()) await visit(join(directory, entry.name), path);
      else if (entry.isFile()) hash.update(await readFile(join(directory, entry.name)));
      else throw new Error("Unexpected checkout entry");
      hash.update("\0");
    }
  };
  await visit(root, "");
  return hash.digest("hex");
}

class OpenGrepBatchFixture implements ScannerPort {
  readonly scannedCommits: string[] = [];

  constructor(private readonly outcomes: Array<readonly NormalizedFindingEvidence[] | OpenGrepScannerError>) {}

  async scan(checkout: SourceCheckout): Promise<readonly NormalizedFindingEvidence[]> {
    this.scannedCommits.push(checkout.commitSha);
    const outcome = this.outcomes.shift();
    if (outcome === undefined) throw new OpenGrepScannerError("scan_failed");
    if (outcome instanceof OpenGrepScannerError) throw outcome;
    return outcome;
  }
}

class IncrementingClock implements ClockPort {
  private tick = 0;

  now(): Date {
    const value = new Date(Date.UTC(2026, 11, 1, 12, 0, this.tick));
    this.tick += 1;
    return value;
  }
}

const metadata = {
  ruleId: "oms.javascript.dynamic-evaluation",
  cwe: "CWE-95",
  title: "Dynamic expression evaluation",
  description: "Attacker-controlled input may reach dynamic evaluation.",
};

function evidence(
  fingerprint: string,
  marker: string,
  line: number,
  trace?: ScannerEvidenceInput["trace"],
): NormalizedFindingEvidence {
  const primaryLocation = { file: "src/dynamic-evaluation.js", line };
  return normalizeScannerEvidence({
    fingerprint,
    issueMetadata: metadata,
    primaryLocation,
    ...(trace === undefined ? {} : { trace }),
    sarif: {
      version: "2.1.0",
      marker,
      runs: [{
        tool: { driver: { name: "OpenGrep", rules: [{ id: metadata.ruleId }] } },
        results: [{
          ruleId: metadata.ruleId,
          fingerprints: { "matchBasedId/v1": fingerprint },
          locations: [{ physicalLocation: { artifactLocation: { uri: primaryLocation.file }, region: { startLine: line } } }],
        }],
      }],
      projection: { primaryLocation, ...(trace === undefined ? {} : { trace }) },
    },
  });
}

function tpEvidencePair(): { noTrace: NormalizedFindingEvidence; traced: NormalizedFindingEvidence } {
  const trace = [
    { kind: "source" as const, location: { file: "src/dynamic-evaluation.js", line: 1 }, explanation: "Expression enters the function." },
    { kind: "sink" as const, location: { file: "src/dynamic-evaluation.js", line: 2 }, explanation: "Expression reaches eval." },
  ];
  const traced = evidence("tp-stable-fingerprint", "tp-traced-v1", 1, trace);
  for (let index = 0; index < 1_000; index += 1) {
    const noTrace = evidence("tp-stable-fingerprint", `tp-no-trace-v1-${String(index)}`, 2);
    if (noTrace.sarifHash < traced.sarifHash) return { noTrace, traced };
  }
  throw new Error("Unable to order deterministic E2E findings");
}

function graphCounts(path: string): GraphCounts {
  const database = new DatabaseSync(path);
  try {
    return Object.fromEntries([
      "issues",
      "findings",
      "scan_findings",
      "triage_results",
      "remediation_results",
    ].map((table) => [
      table,
      (database.prepare(`SELECT count(*) AS count FROM ${table}`).get() as { count: number }).count,
    ])) as unknown as GraphCounts;
  } finally {
    database.close();
  }
}

function databaseRows<T>(path: string, sql: string): T[] {
  const database = new DatabaseSync(path);
  try {
    return database.prepare(sql).all() as T[];
  } finally {
    database.close();
  }
}

function enclosedJson(prompt: string, tag: string): unknown {
  const match = new RegExp(`<${tag}>\\n([\\s\\S]*?)\\n</${tag}>`, "u").exec(prompt);
  if (match?.[1] === undefined) throw new Error(`Missing ${tag}`);
  return JSON.parse(match[1]);
}

afterEach(async () => {
  await Promise.all(directories.splice(0).map((directory) => rm(directory, { force: true, recursive: true })));
});

describe("Phase 8 controlled multi-scan E2E", () => {
  it("proves onboarding, atomic publication, stable triage, exact-SHA source, and review-only remediation", async () => {
    const fixture = await createGitFixture();
    const baseline = {
      tree: runGit(fixture.work, ["rev-parse", "HEAD^{tree}"]),
      status: runGit(fixture.work, ["status", "--porcelain=v1"]),
      source: await readFile(join(fixture.work, "src", "dynamic-evaluation.js"), "utf8"),
    };
    expect(baseline.status).toBe("");

    const gitProcess = new LocalRemoteProcessRunner(fixture.remote);
    const git = new GitSourceAdapter({
      processRunner: gitProcess,
      gitExecutable: "git",
      commandTimeoutMs: 10_000,
      maxProcessInputBytes: 1_000_000,
      maxProcessOutputBytes: 1_000_000,
      maxObjectDatabaseBytes: 5_000_000,
      maxRepositoryBytes: 2_000_000,
      maxRepositoryFiles: 100,
      maxSourceContextBytes: 100_000,
      temporaryRoot: fixture.gitTemporaryRoot,
    });
    const source = new SwitchableSource(git);
    const processRunner = new RecordingProcessRunner();
    // This executable proves the fail-closed process protocol deterministically.
    // It is test-only and never substitutes for the separate live Codex release gate.
    const codex = new CodexJsonRunner({
      processRunner,
      executable: fixture.codexExecutable,
      codexHome: fixture.codexHome,
      commandTimeoutMs: 10_000,
      maxProcessInputBytes: 2_000_000,
      maxProcessOutputBytes: 1_000_000,
      maxPromptBytes: 1_000_000,
      maxModelOutputBytes: 500_000,
      temporaryRoot: fixture.codexTemporaryRoot,
    });
    const remediationCodex = new CodexRemediationRunner({
      processRunner,
      executable: fixture.codexExecutable,
      codexHome: fixture.codexHome,
      commandTimeoutMs: 10_000,
      maxProcessInputBytes: 2_000_000,
      maxProcessOutputBytes: 1_000_000,
      maxPromptBytes: 1_000_000,
      maxModelOutputBytes: 500_000,
      temporaryRoot: fixture.codexTemporaryRoot,
    });
    const remediationWorkspaces = new GitRemediationWorkspaceFactory({
      processRunner: new NodeProcessRunner(),
      gitExecutable: "git",
      commandTimeoutMs: 10_000,
      maxProcessInputBytes: 1_000_000,
      maxProcessOutputBytes: 1_000_000,
      maxRepositoryBytes: 2_000_000,
      maxRepositoryFiles: 100,
      temporaryRoot: fixture.remediationTemporaryRoot,
    });
    const securityModelAnalyzer = new CodexSecurityModelAdapter(codex);
    const triageAnalyzer = new CodexTriageAdapter(remediationCodex);
    const remediationAnalyzer = new CodexRemediationAdapter(remediationCodex, remediationWorkspaces);
    const { noTrace, traced } = tpEvidencePair();
    const fpFirst = evidence("fp-stable-fingerprint", "fp-first", 2);
    const uncertainFirst = evidence("uncertain-stable-fingerprint", "uncertain-first", 2);
    const changed = evidence("tp-stable-fingerprint", "tp-changed-v2", 1, traced.trace);
    const fpLater = evidence("fp-stable-fingerprint", "fp-later", 2);
    const uncertainLater = evidence("uncertain-stable-fingerprint", "uncertain-later", 2);
    const scanner = new OpenGrepBatchFixture([
      [traced, fpFirst, noTrace, uncertainFirst],
      new OpenGrepScannerError("invalid_sarif"),
      [uncertainLater, changed, noTrace, fpLater],
    ]);
    const repository = new SqliteStateRepository(fixture.databasePath, {
      evidenceProjector: {
        project(sarif) {
          return sarif.projection as { primaryLocation: { file: string; line: number }; trace?: typeof traced.trace };
        },
      },
    });
    await repository.open();
    const clock = new IncrementingClock();
    const onboardingWorker = new ProjectOnboardingWorker({
      persistence: repository,
      repositorySource: source,
      securityModelAnalyzer,
      jobTimeoutMs: 30_000,
      maxRepositorySourceBytes: 1_000_000,
      maxRepositoryFiles: 100,
    });
    const scanWorker = new ScanWorker({
      persistence: repository,
      repositorySource: source,
      scanner,
      triageAnalyzer,
      remediationAnalyzer,
      clock,
      jobTimeoutMs: 60_000,
      maxPromptBytes: 1_000_000,
    });
    const projects = new ProjectService(repository, onboardingWorker, clock);
    const scans = new ScanService(repository, scanWorker, clock);
    const issues = new IssueService(repository);
    const sources = new FindingSourceService(repository, source);
    const app = createApp({ projects, scans, issues, sources });

    try {
      onboardingWorker.start();
      await onboardingWorker.ready();
      const acceptedProject = await request(app)
        .post("/api/projects")
        .set("Content-Type", "application/json")
        .send({ name: "Controlled E2E", repositoryUrl: CANONICAL_URL })
        .expect(202);
      expect(projectResourceSchema.parse(acceptedProject.body)).toMatchObject({
        project: { stage: "queued" },
        latestCompletedScanId: null,
        counts: { newCount: 0, openCount: 0 },
      });
      const projectId = acceptedProject.body.project.id as number;
      await onboardingWorker.drain();
      const completedProject = await request(app).get(`/api/projects/${String(projectId)}`).expect(200);
      expect(projectResourceSchema.parse(completedProject.body)).toMatchObject({ project: { stage: "completed" } });

      const analysisRequests = () => processRunner.requests.filter(({ args }) => args.includes("--output-schema"));
      const securityPrompts = () => analysisRequests().filter(({ stdin }) => stdin?.startsWith("BUILD PROJECT SECURITY MODEL"));
      const triagePrompts = () => analysisRequests().filter(({ stdin }) => stdin?.startsWith("TRIAGE ONE SECURITY ISSUE"));
      const remediationPrompts = () => analysisRequests().filter(({ stdin }) => stdin?.startsWith("PERFORM A REVIEW-ONLY REMEDIATION"));
      expect(securityPrompts()).toHaveLength(1);
      expect(securityPrompts()[0]?.stdin).toContain("dynamic-evaluation.js");
      expect(securityPrompts()[0]?.stdin).not.toContain(fixture.root);

      const acceptedFirst = await request(app)
        .post(`/api/projects/${String(projectId)}/scans`)
        .set("Content-Type", "application/json")
        .send({})
        .expect(202);
      const firstScanId = acceptedFirst.body.scan.id as number;
      expect(scanResourceSchema.parse(acceptedFirst.body)).toMatchObject({
        scan: { stage: "queued" },
        newCount: null,
        openCount: null,
      });
      await request(app).get(`/api/projects/${String(projectId)}/scans/${String(firstScanId)}/issues`).expect(409, {
        error: { code: "scan_not_completed", message: "Issues are available only for completed scans." },
      });

      scanWorker.start();
      await scanWorker.ready();
      await scanWorker.drain();
      const firstScan = await request(app).get(`/api/projects/${String(projectId)}/scans/${String(firstScanId)}`).expect(200);
      expect(scanResourceSchema.parse(firstScan.body)).toMatchObject({
        scan: { stage: "completed", commitSha: fixture.firstCommit },
        newCount: 1,
        openCount: 0,
      });
      expect(graphCounts(fixture.databasePath)).toEqual({
        issues: 3,
        findings: 4,
        scan_findings: 4,
        triage_results: 3,
        remediation_results: 2,
      });
      expect(triagePrompts()).toHaveLength(3);
      const firstTpTriage = triagePrompts().find(({ stdin }) => stdin?.includes("tp-stable-fingerprint"));
      expect(firstTpTriage).toBeDefined();
      expect(enclosedJson(firstTpTriage?.stdin ?? "", "issue_findings_sarif")).toEqual(
        [noTrace.sarif, traced.sarif],
      );
      expect(remediationPrompts()).toHaveLength(2);
      expect(remediationPrompts().map(({ stdin }) => (enclosedJson(stdin ?? "", "finding_sarif") as { marker: string }).marker).sort())
        .toEqual([(noTrace.sarif as { marker: string }).marker, "tp-traced-v1"].sort());

      fixture.advanceRemote();
      const graphAfterFirst = graphCounts(fixture.databasePath);
      const acceptedFailed = await request(app)
        .post(`/api/projects/${String(projectId)}/scans`)
        .set("Content-Type", "application/json")
        .send({})
        .expect(202);
      const failedScanId = acceptedFailed.body.scan.id as number;
      await scanWorker.drain();
      const failedScan = await request(app).get(`/api/projects/${String(projectId)}/scans/${String(failedScanId)}`).expect(200);
      expect(scanResourceSchema.parse(failedScan.body)).toMatchObject({
        scan: { stage: "failed", commitSha: fixture.secondCommit },
        newCount: null,
        openCount: null,
      });
      expect(graphCounts(fixture.databasePath)).toEqual(graphAfterFirst);
      await request(app).get(`/api/projects/${String(projectId)}/scans/${String(failedScanId)}/issues`).expect(409);
      const projectAfterFailure = await request(app).get(`/api/projects/${String(projectId)}`).expect(200);
      expect(projectResourceSchema.parse(projectAfterFailure.body)).toMatchObject({
        latestCompletedScanId: firstScanId,
        counts: { newCount: 1, openCount: 0 },
      });

      await scanWorker.stop();
      const acceptedSecond = await request(app)
        .post(`/api/projects/${String(projectId)}/scans`)
        .set("Content-Type", "application/json")
        .send({})
        .expect(202);
      const secondScanId = acceptedSecond.body.scan.id as number;
      expect(scanResourceSchema.parse(acceptedSecond.body)).toMatchObject({ newCount: null, openCount: null });
      await request(app).get(`/api/projects/${String(projectId)}/scans/${String(secondScanId)}/issues`).expect(409);
      const projectWhileQueued = await request(app).get(`/api/projects/${String(projectId)}`).expect(200);
      expect(projectResourceSchema.parse(projectWhileQueued.body)).toMatchObject({
        latestCompletedScanId: firstScanId,
        counts: { newCount: 1, openCount: 0 },
      });

      scanWorker.start();
      await scanWorker.ready();
      await scanWorker.drain();
      const secondScan = await request(app).get(`/api/projects/${String(projectId)}/scans/${String(secondScanId)}`).expect(200);
      expect(scanResourceSchema.parse(secondScan.body)).toMatchObject({
        scan: { stage: "completed", commitSha: fixture.secondCommit },
        newCount: 0,
        openCount: 1,
      });
      const finalProject = await request(app).get(`/api/projects/${String(projectId)}`).expect(200);
      expect(projectResourceSchema.parse(finalProject.body)).toMatchObject({
        latestCompletedScanId: secondScanId,
        counts: { newCount: 0, openCount: 1 },
      });
      expect(graphCounts(fixture.databasePath)).toEqual({
        issues: 3,
        findings: 7,
        scan_findings: 8,
        triage_results: 3,
        remediation_results: 3,
      });
      expect(databaseRows<{ id: number }>(fixture.databasePath, "SELECT id FROM scans ORDER BY id").map(({ id }) => id))
        .toEqual([firstScanId, failedScanId, secondScanId]);
      expect(triagePrompts()).toHaveLength(3);
      expect(remediationPrompts()).toHaveLength(3);
      expect(remediationPrompts().filter(({ stdin }) => stdin?.includes("tp-no-trace-v1-"))).toHaveLength(1);
      expect(remediationPrompts().filter(({ stdin }) => stdin?.includes("tp-changed-v2"))).toHaveLength(1);
      expect(scanner.scannedCommits).toEqual([fixture.firstCommit, fixture.secondCommit, fixture.secondCommit]);

      const firstIssuesResponse = await request(app)
        .get(`/api/projects/${String(projectId)}/scans/${String(firstScanId)}/issues`)
        .expect(200);
      const firstIssues = issuesResponseSchema.parse(firstIssuesResponse.body);
      expect(firstIssues).toMatchObject({ counts: { newCount: 1, openCount: 0 }, filteredCount: 1 });
      expect(firstIssues.items).toHaveLength(1);
      expect(JSON.stringify(firstIssuesResponse.body)).not.toContain('"verdict"');
      const issueId = firstIssues.items[0]!.id;
      expect(firstIssues.items[0]!.primaryLocation).toEqual(noTrace.primaryLocation);
      const hiddenIssueIds = databaseRows<{ issue_id: number }>(fixture.databasePath, `
        SELECT triage_results.issue_id
        FROM triage_results
        WHERE triage_results.verdict IN ('FP', 'Uncertain')
        ORDER BY triage_results.issue_id
      `).map(({ issue_id }) => issue_id);
      expect(hiddenIssueIds).toHaveLength(2);
      for (const hiddenIssueId of hiddenIssueIds) {
        await request(app)
          .get(`/api/projects/${String(projectId)}/scans/${String(firstScanId)}/issues/${String(hiddenIssueId)}`)
          .expect(404);
      }

      const defaultDetailResponse = await request(app)
        .get(`/api/projects/${String(projectId)}/scans/${String(firstScanId)}/issues/${String(issueId)}`)
        .expect(200);
      const defaultDetail = issueDetailResponseSchema.parse(defaultDetailResponse.body);
      expect(defaultDetail.selectedFinding).toMatchObject({
        sarifHash: noTrace.sarifHash,
        primaryLocation: noTrace.primaryLocation,
        trace: [],
      });
      expect(defaultDetail.navigation).toMatchObject({
        position: 1,
        count: 2,
        previousFindingId: null,
      });
      expect(defaultDetail.navigation.nextFindingId).toBeGreaterThan(defaultDetail.selectedFinding.id);
      expect(JSON.stringify(defaultDetailResponse.body)).not.toContain('"verdict"');
      const nextFindingId = defaultDetail.navigation.nextFindingId!;
      const nextDetailResponse = await request(app)
        .get(`/api/projects/${String(projectId)}/scans/${String(firstScanId)}/issues/${String(issueId)}?findingId=${String(nextFindingId)}`)
        .expect(200);
      const nextDetail = issueDetailResponseSchema.parse(nextDetailResponse.body);
      expect(nextDetail.selectedFinding).toMatchObject({ sarifHash: traced.sarifHash, trace: traced.trace });
      expect(nextDetail.navigation).toEqual({
        position: 2,
        count: 2,
        previousFindingId: defaultDetail.selectedFinding.id,
        nextFindingId: null,
      });
      const notCompletedBody = {
        error: { code: "scan_not_completed", message: "Issues are available only for completed scans." },
      };
      await request(app)
        .get(`/api/projects/${String(projectId)}/scans/${String(failedScanId)}/issues/${String(issueId)}`)
        .expect(409, notCompletedBody);
      await request(app)
        .get(`/api/projects/${String(projectId)}/scans/${String(failedScanId)}/issues/${String(issueId)}/findings/${String(defaultDetail.selectedFinding.id)}/source`)
        .expect(409, notCompletedBody);

      const resolveCallsBeforeSource = source.resolveCalls;
      const sourceResponse = await request(app)
        .get(`/api/projects/${String(projectId)}/scans/${String(firstScanId)}/issues/${String(issueId)}/findings/${String(defaultDetail.selectedFinding.id)}/source`)
        .expect(200);
      const exactSource = findingSourceResponseSchema.parse(sourceResponse.body);
      expect(exactSource.commitSha).toBe(fixture.firstCommit);
      expect(exactSource.excerpts.flatMap(({ excerpt }) => excerpt.lines)).toContain("  return eval(expression);");
      expect(exactSource.excerpts.flatMap(({ excerpt }) => excerpt.lines)).not.toContain("  return (0, eval)(expression);");
      expect(source.resolveCalls).toBe(resolveCallsBeforeSource);

      source.failHttpSource = true;
      await request(app)
        .get(`/api/projects/${String(projectId)}/scans/${String(firstScanId)}/issues/${String(issueId)}/findings/${String(defaultDetail.selectedFinding.id)}/source`)
        .expect(503, { error: { code: "source_unavailable", message: "Source at the scanned commit is unavailable." } });
      const persistedDetailAfterSourceFailure = await request(app)
        .get(`/api/projects/${String(projectId)}/scans/${String(firstScanId)}/issues/${String(issueId)}`)
        .expect(200);
      expect(issueDetailResponseSchema.parse(persistedDetailAfterSourceFailure.body)).toEqual(defaultDetail);

      expect(analysisRequests()).toHaveLength(7);
      for (const processRequest of analysisRequests()) {
        const expectedSandbox = processRequest.stdin?.startsWith("PERFORM A REVIEW-ONLY REMEDIATION")
          ? "workspace-write"
          : "read-only";
        expect(processRequest.args).toEqual(expect.arrayContaining(["--model", "gpt-6-luna", "--sandbox", expectedSandbox]));
        expect(processRequest.args).toContain('model_reasoning_effort="medium"');
        expect(processRequest.cwd).not.toContain(fixture.work);
      }
      expect(await readdir(fixture.codexTemporaryRoot)).toEqual([]);
      expect(await readdir(fixture.remediationTemporaryRoot)).toEqual([]);
      const scanCheckoutObservations = source.checkoutObservations.filter(({ workspace }) => workspace.kind === "scan_processing");
      expect(scanCheckoutObservations).toHaveLength(3);
      expect(scanCheckoutObservations.every(({ before, beforeCleanup }) => before === beforeCleanup)).toBe(true);
      expect(runGit(fixture.work, ["rev-parse", "HEAD^{tree}"])).toBe(baseline.tree);
      expect(runGit(fixture.work, ["status", "--porcelain=v1"])).toBe(baseline.status);
      expect(await readFile(join(fixture.work, "src", "dynamic-evaluation.js"), "utf8")).toBe(baseline.source);
    } finally {
      await scanWorker.stop();
      await onboardingWorker.stop();
      await repository.close();
    }
  }, 120_000);
});
