import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { afterEach, describe, expect, it } from "vitest";
import { publicGitHubUrlInputSchema, type ProjectSecurityModel } from "../../shared/domain.js";
import type { RemediationOutput, TriageOutput } from "../../shared/provider-contracts.js";
import { normalizeScannerEvidence } from "../normalization.js";
import type {
  EvidenceProjection,
  PublicationStep,
  PublishScanBundle,
  ScanClassification,
} from "./contracts.js";
import { publishScanBundleSchema } from "./contracts.js";
import { ScanEvidenceError, StateRepositoryError } from "./errors.js";
import { openSqliteDatabase } from "./schema.js";
import { SqliteStateRepository } from "./state-repository.js";

const directories: string[] = [];
const createdAt = "2026-12-01T12:00:00.000Z";
const laterAt = "2026-12-01T13:00:00.000Z";
const commitSha = "a".repeat(40);

const model: ProjectSecurityModel = {
  domains: [{ name: "Runtime", impactTags: ["runtime-integrity"] }],
  applicableCwes: ["CWE-95"],
  severityTaxonomy: {
    critical: "Complete compromise.", high: "Substantial impact.", medium: "Constrained impact.",
    low: "Limited impact.", info: "Hardening.",
  },
  assessmentRules: ["Arbitrary code execution is critical."],
};

const evidenceLocations = [{ file: "src/index.ts", line: 4, explanation: "Input reaches eval." }];
const severity = {
  level: "critical" as const,
  confidence: "high" as const,
  rationale: "Runtime compromise.",
  impact: "Runtime integrity compromise.",
  impactTags: ["runtime-integrity"],
};

function triage(verdict: "TP" | "FP" | "Uncertain" = "TP"): TriageOutput {
  if (verdict === "FP") return {
    reachability: { verdict, confidence: "high", rationale: "Unreachable.", evidence: evidenceLocations, relevantCodeLocations: evidenceLocations, prerequisites: [] },
    severity: null,
  };
  if (verdict === "Uncertain") return {
    reachability: {
      verdict, confidence: "low", rationale: "Runtime wiring is unknown.", evidence: [], relevantCodeLocations: evidenceLocations,
      prerequisites: ["The route is registered."], uncertaintyOrMissingContext: "Runtime registration is missing.",
    },
    severity,
  };
  return {
    reachability: { verdict, confidence: "high", rationale: "Reachable.", evidence: evidenceLocations, relevantCodeLocations: evidenceLocations, prerequisites: ["Attacker controls input."] },
    severity,
  };
}

const remediation: RemediationOutput = {
  outcome: "generated",
  remediationConfidence: "high",
  remediationExplanation: "Replace dynamic evaluation.",
  limitations: [],
  proposedDiff: "--- a/src/index.ts\n+++ b/src/index.ts\n@@ -4 +4 @@\n-eval(input)\n+parse(input)",
  whatChanged: "Removed eval.",
  howThisAddressesIssue: "Input is not executed.",
  validationRecommendations: ["Run parser tests."],
};

const metadata = {
  ruleId: "javascript.security.eval",
  cwe: "CWE-95",
  title: "Dynamic evaluation",
  description: "Untrusted input reaches eval.",
};

function evidence(fingerprint: string, marker: string, line = 4, metadataValue = metadata) {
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

afterEach(async () => {
  await Promise.all(directories.splice(0).map((directory) => rm(directory, { recursive: true, force: true })));
});

async function pathFor(name = "state.sqlite") {
  const directory = await mkdtemp(join(tmpdir(), "oh-my-scan-repository-"));
  directories.push(directory);
  return join(directory, ".data", name);
}

async function repositoryAt(path: string, options: ConstructorParameters<typeof SqliteStateRepository>[1] = {}) {
  const repository = new SqliteStateRepository(path, { evidenceProjector: projector, ...options });
  await repository.open();
  return repository;
}

async function completedProject(repository: SqliteStateRepository, suffix: string) {
  const project = await repository.createProject({ name: `Project ${suffix}`, repositoryUrl: `https://github.com/example/project-${suffix}`, createdAt });
  repository.advanceProject(project.id, { expectedStage: "queued", nextStage: "downloading" });
  repository.advanceProject(project.id, { expectedStage: "downloading", nextStage: "identifying_security_model" });
  repository.advanceProject(project.id, { expectedStage: "identifying_security_model", nextStage: "saving", securityModel: model });
  return repository.advanceProject(project.id, { expectedStage: "saving", nextStage: "completed" });
}

async function savingScan(repository: SqliteStateRepository, projectId: number, timestamp = createdAt) {
  const scan = await repository.createScan({ projectId, createdAt: timestamp });
  repository.advanceScan(scan.id, { expectedStage: "queued", nextStage: "downloading" });
  repository.advanceScan(scan.id, { expectedStage: "downloading", nextStage: "scanning", commitSha });
  repository.advanceScan(scan.id, { expectedStage: "scanning", nextStage: "uploading_findings" });
  repository.advanceScan(scan.id, { expectedStage: "uploading_findings", nextStage: "importing_project_data" });
  repository.advanceScan(scan.id, { expectedStage: "importing_project_data", nextStage: "triaging" });
  repository.advanceScan(scan.id, { expectedStage: "triaging", nextStage: "saving_triage_results" });
  repository.advanceScan(scan.id, { expectedStage: "saving_triage_results", nextStage: "remediating" });
  return repository.advanceScan(scan.id, { expectedStage: "remediating", nextStage: "saving" });
}

function bundleFor(
  classification: ScanClassification,
  verdicts: Readonly<Record<string, "TP" | "FP" | "Uncertain">> = {},
): PublishScanBundle {
  const outputs = new Map<string, TriageOutput>();
  for (const issue of classification.issues) {
    if (issue.issueId === null) outputs.set(issue.fingerprint, triage(verdicts[issue.fingerprint] ?? "TP"));
  }
  return {
    classification,
    triage: [...outputs].map(([fingerprint, output]) => ({
      fingerprint,
      findingSarifHashes: classification.issues.find((issue) => issue.fingerprint === fingerprint)!.findings.map(({ evidence: item }) => item.sarifHash),
      output,
    })),
    remediation: classification.issues.flatMap((issue) => {
      const verdict = issue.triage?.verdict ?? outputs.get(issue.fingerprint)?.reachability.verdict;
      return issue.findings
        .filter(({ findingId }) => findingId === null && verdict === "TP")
        .map(({ evidence: item }) => ({ fingerprint: issue.fingerprint, sarifHash: item.sarifHash, output: remediation }));
    }),
    createdAt: laterAt,
  };
}

function graphCounts(database: DatabaseSync) {
  return Object.fromEntries(["issues", "findings", "scan_findings", "triage_results", "remediation_results"].map((table) => [
    table,
    (database.prepare(`SELECT count(*) AS count FROM ${table}`).get() as { count: number }).count,
  ]));
}

describe("SQLite state repository lifecycle", () => {
  it("creates AUTOINCREMENT resources, enforces transitions, stores only fixed failures, and recovers fixed SHA", async () => {
    const path = await pathFor();
    const repository = await repositoryAt(path);
    const project = await repository.createProject({ name: "Example", repositoryUrl: "https://github.com/example/project", createdAt });
    expect(project).toMatchObject({ id: 1, stage: "queued" });
    expect(repository.listRecoverableProjects().map(({ id }) => id)).toEqual([project.id]);
    expect(() => repository.advanceProject(project.id, { expectedStage: "downloading", nextStage: "identifying_security_model" })).toThrow(StateRepositoryError);
    repository.advanceProject(project.id, { expectedStage: "queued", nextStage: "downloading" });
    repository.advanceProject(project.id, { expectedStage: "downloading", nextStage: "identifying_security_model" });
    repository.advanceProject(project.id, { expectedStage: "identifying_security_model", nextStage: "saving", securityModel: model });
    repository.advanceProject(project.id, { expectedStage: "saving", nextStage: "completed" });

    const scan = await repository.createScan({ projectId: project.id, createdAt });
    repository.advanceScan(scan.id, { expectedStage: "queued", nextStage: "downloading" });
    repository.advanceScan(scan.id, { expectedStage: "downloading", nextStage: "scanning", commitSha });
    expect(repository.listRecoverableScans()[0]).toMatchObject({ id: scan.id, commitSha });
    await repository.close();

    const reopened = await repositoryAt(path);
    expect(reopened.listRecoverableScans()[0]).toMatchObject({ id: scan.id, commitSha });
    const hostile = "/home/user/private.ts token=secret prompt subprocess stderr";
    expect(() => (reopened.failScan as (id: number, reason: unknown) => unknown)(scan.id, hostile)).toThrow();
    expect(reopened.getScan(project.id, scan.id)).toMatchObject({ stage: "scanning", error: null });
    const failed = reopened.failScan(scan.id, "invalid_output");
    expect(failed).toMatchObject({ stage: "failed", error: "Analysis returned invalid output." });
    expect(failed.error).not.toContain("private.ts");
    expect(() => reopened.failScan(scan.id, "internal_error")).toThrow(StateRepositoryError);

    const doomed = await reopened.createProject({ name: "Doomed", repositoryUrl: "https://github.com/example/doomed", createdAt });
    reopened.advanceProject(doomed.id, { expectedStage: "queued", nextStage: "downloading" });
    reopened.advanceProject(doomed.id, { expectedStage: "downloading", nextStage: "identifying_security_model" });
    reopened.advanceProject(doomed.id, { expectedStage: "identifying_security_model", nextStage: "saving", securityModel: model });
    expect(() => (reopened.failProject as (id: number, reason: unknown) => unknown)(doomed.id, { reason: "internal_error", raw: hostile })).toThrow();
    expect(reopened.failProject(doomed.id, "repository_access_failed")).toMatchObject({
      stage: "failed", error: "Repository access failed.",
    });
    expect(reopened.retryProjectOnboarding(doomed.id)).toMatchObject({
      id: doomed.id, stage: "queued", securityModel: null, error: null,
    });
    expect(() => reopened.retryProjectOnboarding(doomed.id)).toThrowError(expect.objectContaining({ code: "invalid_state" }));
    expect(() => reopened.retryProjectOnboarding(project.id)).toThrowError(expect.objectContaining({ code: "invalid_state" }));
    expect(() => reopened.retryProjectOnboarding(999_999)).toThrowError(expect.objectContaining({ code: "not_found" }));
    await reopened.close();
  });

  it("normalizes public URL variants to one identity and rejects noncanonical repository writes", async () => {
    const repository = await repositoryAt(await pathFor());
    const plain = publicGitHubUrlInputSchema.parse("https://github.com/Example/Project");
    const suffixed = publicGitHubUrlInputSchema.parse("https://github.com/example/project.git");
    expect(suffixed).toBe(plain);
    await repository.createProject({ name: "Example", repositoryUrl: plain, createdAt });
    await expect(repository.createProject({ name: "Again", repositoryUrl: suffixed, createdAt })).rejects.toMatchObject({ code: "conflict" });
    await expect(repository.createProject({ name: "Raw suffix", repositoryUrl: "https://github.com/example/raw.git", createdAt })).rejects.toThrow();
    await repository.close();
  });

  it("distinguishes absent and incomplete projects when creating scans", async () => {
    const repository = await repositoryAt(await pathFor());
    const project = await repository.createProject({ name: "Example", repositoryUrl: "https://github.com/example/project", createdAt });
    await expect(repository.createScan({ projectId: project.id + 999, createdAt })).rejects.toMatchObject({ code: "not_found" });
    await expect(repository.createScan({ projectId: project.id, createdAt })).rejects.toMatchObject({ code: "invalid_state" });
    await repository.close();
  });
});

describe("read-only classification and atomic publication", () => {
  it("groups, deduplicates, validates metadata/hash, and does not mutate the graph", async () => {
    const path = await pathFor();
    const repository = await repositoryAt(path);
    const project = await completedProject(repository, "classify");
    const scan = await savingScan(repository, project.id);
    const one = evidence("fingerprint", "one");
    const classification = repository.classifyScan(project.id, scan.id, [one, one]);
    expect(classification.issues).toHaveLength(1);
    expect(classification.issues[0]?.findings).toHaveLength(1);
    const raw = openSqliteDatabase(path);
    expect(graphCounts(raw)).toEqual({ issues: 0, findings: 0, scan_findings: 0, triage_results: 0, remediation_results: 0 });
    raw.close();
    expect(() => repository.classifyScan(project.id, scan.id, [
      one,
      evidence("fingerprint", "two", 5, { ...metadata, title: "Conflicting" }),
    ])).toThrow(ScanEvidenceError);
    expect(() => repository.classifyScan(project.id, scan.id, [
      { ...one, sarifHash: "0".repeat(64) } as typeof one,
    ])).toThrow(ScanEvidenceError);
    await repository.close();
  });

  it("publishes a complete TP graph and exposes verdict-free completed projections", async () => {
    const repository = await repositoryAt(await pathFor());
    const project = await completedProject(repository, "publish");
    const scan = await savingScan(repository, project.id);
    const classification = repository.classifyScan(project.id, scan.id, [evidence("fingerprint", "z", 9), evidence("fingerprint", "a", 3)]);
    const completed = repository.publishScan(bundleFor(classification));
    expect(completed.stage).toBe("completed");
    expect(repository.getProjectResource(project.id)).toMatchObject({ latestCompletedScanId: scan.id, counts: { newCount: 1, openCount: 0 } });
    expect(repository.getScanResource(project.id, scan.id)).toMatchObject({ newCount: 1, openCount: 0 });
    const visible = repository.listVisibleIssues(project.id, scan.id);
    expect(visible.items).toHaveLength(1);
    expect(visible.items[0]).not.toHaveProperty("verdict");
    const detail = repository.getVisibleIssue(project.id, scan.id, visible.items[0]!.id)!;
    expect(detail).not.toHaveProperty("verdict");
    expect(detail.findings).toHaveLength(2);
    expect(detail.findings.map(({ id }) => id)).toEqual([...detail.findings.map(({ id }) => id)].sort((a, b) => a - b));
    expect(visible.items[0]?.primaryLocation).toEqual(detail.findings[0]?.primaryLocation);
    const sourceData = repository.getVisibleFindingSourceData(project.id, scan.id, visible.items[0]!.id, detail.findings[0]!.id)!;
    expect(sourceData).toMatchObject({ repositoryUrl: project.repositoryUrl, commitSha, evidence: { fingerprint: "fingerprint" } });
    expect(sourceData.evidence.trace).toEqual([]);
    expect(repository.getVisibleFindingSourceData(project.id, scan.id, visible.items[0]!.id, 999)).toBeNull();
    await repository.close();
  });

  it("publishes an explicit empty evidence batch as completed with zero counts", async () => {
    const path = await pathFor();
    const repository = await repositoryAt(path);
    const project = await completedProject(repository, "empty");
    const scan = await savingScan(repository, project.id);
    const classification = repository.classifyScan(project.id, scan.id, []);
    expect(classification.issues).toEqual([]);
    expect(repository.publishScan(bundleFor(classification))).toMatchObject({ stage: "completed" });
    expect(repository.getScanResource(project.id, scan.id)).toMatchObject({ newCount: 0, openCount: 0 });
    expect(repository.getProjectResource(project.id)).toMatchObject({ counts: { newCount: 0, openCount: 0 } });
    const raw = openSqliteDatabase(path);
    expect(graphCounts(raw)).toEqual({ issues: 0, findings: 0, scan_findings: 0, triage_results: 0, remediation_results: 0 });
    raw.close();
    await repository.close();
  });

  it.each(["issue", "finding", "registration", "triage", "remediation", "complete"] as const)(
    "rolls back every graph row when publication fails after %s",
    async (step) => {
      const path = await pathFor(`${step}.sqlite`);
      const observer = { after(current: PublicationStep) { if (current === step) throw new Error("failpoint"); } };
      const repository = await repositoryAt(path, { publicationObserver: observer });
      const project = await completedProject(repository, `rollback-${step}`);
      const scan = await savingScan(repository, project.id);
      const classification = repository.classifyScan(project.id, scan.id, [evidence("rollback", step)]);
      expect(() => repository.publishScan(bundleFor(classification))).toThrow(/failpoint/u);
      const raw = openSqliteDatabase(path);
      expect(graphCounts(raw)).toEqual({ issues: 0, findings: 0, scan_findings: 0, triage_results: 0, remediation_results: 0 });
      raw.close();
      expect(repository.getScan(project.id, scan.id)?.stage).toBe("saving");
      await repository.close();
    },
  );

  it("rejects missing/extra analysis and leaves the scan unpublished", async () => {
    const path = await pathFor();
    const repository = await repositoryAt(path);
    const project = await completedProject(repository, "invalid-bundle");
    const scan = await savingScan(repository, project.id);
    const classification = repository.classifyScan(project.id, scan.id, [evidence("missing", "one")]);
    expect(() => repository.publishScan({ ...bundleFor(classification), triage: [] })).toThrow(/triage/u);
    const wrongTriageCoverage = bundleFor(classification);
    wrongTriageCoverage.triage[0]!.findingSarifHashes = ["0".repeat(64)];
    expect(() => repository.publishScan(wrongTriageCoverage)).toThrow(/cover/u);
    expect(() => repository.publishScan({ ...bundleFor(classification), remediation: [] })).toThrow(/remediation/u);
    expect(repository.getScan(project.id, scan.id)?.stage).toBe("saving");
    expect(repository.failScan(scan.id, "invalid_output").stage).toBe("failed");
    const raw = openSqliteDatabase(path);
    expect(graphCounts(raw)).toEqual({ issues: 0, findings: 0, scan_findings: 0, triage_results: 0, remediation_results: 0 });
    raw.close();
    await repository.close();
  });

  it("reuses issue triage and unchanged findings while remediating each changed TP finding once", async () => {
    const path = await pathFor();
    const repository = await repositoryAt(path);
    const project = await completedProject(repository, "repeat");
    const original = evidence("same-issue", "one");
    const first = await savingScan(repository, project.id);
    repository.publishScan(bundleFor(repository.classifyScan(project.id, first.id, [original])));

    const second = await savingScan(repository, project.id, laterAt);
    const repeated = repository.classifyScan(project.id, second.id, [original]);
    expect(repeated.issues[0]).toMatchObject({ issueId: expect.any(Number), triage: { verdict: "TP" } });
    expect(repeated.issues[0]?.findings[0]).toMatchObject({ findingId: expect.any(Number), remediation: { outcome: "generated" } });
    repository.publishScan(bundleFor(repeated));
    expect(repository.getScanResource(project.id, second.id)).toMatchObject({ newCount: 0, openCount: 1 });
    expect(repository.getProjectResource(project.id)).toMatchObject({ latestCompletedScanId: second.id, counts: { newCount: 0, openCount: 1 } });

    const third = await savingScan(repository, project.id, "2026-12-01T14:00:00.000Z");
    expect(repository.getProjectResource(project.id)).toMatchObject({
      latestCompletedScanId: second.id,
      counts: { newCount: 0, openCount: 1 },
    });
    const changed = repository.classifyScan(project.id, third.id, [original, evidence("same-issue", "two")]);
    expect(changed.issues[0]?.findings.filter(({ findingId }) => findingId === null)).toHaveLength(1);
    expect(() => repository.publishScan({ ...bundleFor(changed), remediation: [] })).toThrow(/remediation/u);
    repository.publishScan(bundleFor(changed));
    const raw = openSqliteDatabase(path);
    expect(graphCounts(raw)).toEqual({ issues: 1, findings: 2, scan_findings: 4, triage_results: 1, remediation_results: 2 });
    raw.close();
    await repository.close();
  });

  it("orders visible issues by semantic severity and then stable issue ID", async () => {
    const repository = await repositoryAt(await pathFor());
    const project = await completedProject(repository, "severity-order");
    const scan = await savingScan(repository, project.id);
    const classification = repository.classifyScan(project.id, scan.id, [
      evidence("info-a", "info-a"),
      evidence("critical", "critical"),
      evidence("info-b", "info-b"),
      evidence("medium", "medium"),
      evidence("high", "high"),
      evidence("low", "low"),
    ]);
    const bundle = bundleFor(classification);
    const levels: Record<string, "critical" | "high" | "medium" | "low" | "info"> = {
      critical: "critical",
      high: "high",
      medium: "medium",
      low: "low",
      "info-a": "info",
      "info-b": "info",
    };
    for (const draft of bundle.triage) {
      const output = triage("TP");
      if (output.severity === null) throw new Error("Expected TP severity");
      draft.output = { ...output, severity: { ...output.severity, level: levels[draft.fingerprint]! } };
    }
    repository.publishScan(bundle);
    const visible = repository.listVisibleIssues(project.id, scan.id);
    expect(visible.items.map(({ severity }) => severity)).toEqual([
      "critical", "high", "medium", "low", "info", "info",
    ]);
    const infoIds = visible.items.filter(({ severity }) => severity === "info").map(({ id }) => id);
    expect(infoIds).toEqual([...infoIds].sort((left, right) => left - right));
    await repository.close();
  });

  it.each(["FP", "Uncertain"] as const)("reuses one %s triage for later findings without remediation", async (verdict) => {
    const path = await pathFor(`${verdict}.sqlite`);
    const repository = await repositoryAt(path);
    const project = await completedProject(repository, verdict.toLowerCase());
    const scan = await savingScan(repository, project.id);
    const classification = repository.classifyScan(project.id, scan.id, [evidence(`hidden-${verdict}`, verdict)]);
    repository.publishScan(bundleFor(classification, { [`hidden-${verdict}`]: verdict }));
    expect(repository.listVisibleIssues(project.id, scan.id).items).toEqual([]);
    expect(repository.getProjectResource(project.id)?.counts).toEqual({ newCount: 0, openCount: 0 });

    const later = await savingScan(repository, project.id, laterAt);
    const changed = repository.classifyScan(project.id, later.id, [evidence(`hidden-${verdict}`, `${verdict}-later`)]);
    expect(changed.issues[0]).toMatchObject({ issueId: expect.any(Number), triage: { verdict } });
    expect(bundleFor(changed)).toMatchObject({ triage: [], remediation: [] });
    repository.publishScan(bundleFor(changed));
    expect(repository.listVisibleIssues(project.id, later.id).items).toEqual([]);
    const raw = openSqliteDatabase(path);
    expect(graphCounts(raw)).toEqual({ issues: 1, findings: 2, scan_findings: 2, triage_results: 1, remediation_results: 0 });
    const hidden = raw.prepare(`
      SELECT issues.id AS issue_id, findings.id AS finding_id
      FROM issues JOIN findings ON findings.issue_id = issues.id
      WHERE issues.project_id = ? ORDER BY findings.id LIMIT 1
    `).get(project.id) as { issue_id: number; finding_id: number };
    expect(raw.prepare(`
      SELECT count(*) AS count FROM scan_findings
      WHERE scan_id = ? AND finding_id = ?
    `).get(scan.id, hidden.finding_id)).toEqual({ count: 1 });
    expect(repository.getVisibleFindingSourceData(project.id, scan.id, hidden.issue_id, hidden.finding_id)).toBeNull();
    raw.close();
    await repository.close();
  });

  it("detects stale classification after a concurrent scan publishes the same fingerprint", async () => {
    const repository = await repositoryAt(await pathFor());
    const project = await completedProject(repository, "stale");
    const first = await savingScan(repository, project.id);
    const second = await savingScan(repository, project.id, laterAt);
    const item = evidence("race", "one");
    const stale = repository.classifyScan(project.id, first.id, [item]);
    repository.publishScan(bundleFor(repository.classifyScan(project.id, second.id, [item])));
    expect(() => repository.publishScan(bundleFor(stale))).toThrow(/stale/u);
    expect(repository.getScan(project.id, first.id)?.stage).toBe("saving");
    await repository.close();
  });

  it("binds classification snapshots to metadata, primary location, and trace", async () => {
    const repository = await repositoryAt(await pathFor());
    const project = await completedProject(repository, "snapshot-evidence");
    const scan = await savingScan(repository, project.id);
    const classification = repository.classifyScan(project.id, scan.id, [evidence("bound", "one")]);
    const original = classification.issues[0]!.findings[0]!.evidence;
    const mutated = {
      ...classification,
      issues: [{
        ...classification.issues[0]!,
        metadata: { ...classification.issues[0]!.metadata, title: "Mutated title" },
        findings: [{
          ...classification.issues[0]!.findings[0]!,
          evidence: {
            ...original,
            primaryLocation: { ...original.primaryLocation, line: original.primaryLocation.line + 1 },
            trace: [{ kind: "sink" as const, location: { ...original.primaryLocation, line: original.primaryLocation.line + 1 } }],
          },
        }],
      }],
    };
    expect(() => repository.publishScan(bundleFor(mutated))).toThrow(/stale/u);
    expect(repository.getScan(project.id, scan.id)?.stage).toBe("saving");
    await repository.close();
  });

  it("classifies more than 512 valid findings when the configured bound permits it", async () => {
    const repository = await repositoryAt(await pathFor(), { maxFindings: 600 });
    const project = await completedProject(repository, "large-batch");
    const scan = await savingScan(repository, project.id);
    const batch = Array.from({ length: 513 }, (_, index) => evidence("large", `item-${String(index).padStart(3, "0")}`, index + 1));
    const classification = repository.classifyScan(project.id, scan.id, batch);
    expect(classification.issues).toHaveLength(1);
    expect(classification.issues[0]?.findings).toHaveLength(513);
    await repository.close();
  });

  it("supports more than 512 classified issues and analysis drafts within the configured bound", async () => {
    const repository = await repositoryAt(await pathFor(), { maxFindings: 600 });
    const project = await completedProject(repository, "large-issue-batch");
    const scan = await savingScan(repository, project.id);
    const batch = Array.from({ length: 513 }, (_, index) => evidence(`issue-${String(index).padStart(3, "0")}`, `item-${index}`, index + 1));
    const classification = repository.classifyScan(project.id, scan.id, batch);
    expect(classification.issues).toHaveLength(513);
    const bundle = bundleFor(classification);
    expect(bundle.triage).toHaveLength(513);
    expect(bundle.remediation).toHaveLength(513);
    expect(() => publishScanBundleSchema.parse(bundle)).not.toThrow();
    await repository.close();
  });

  it("rolls back publication if final completed-scan decoding fails before commit", async () => {
    const path = await pathFor();
    const repository = await repositoryAt(path);
    const project = await completedProject(repository, "post-commit-decode");
    const scan = await savingScan(repository, project.id);
    const classification = repository.classifyScan(project.id, scan.id, [evidence("decode", "one")]);
    const mutable = repository as unknown as { requireScan(scanId: number): ReturnType<SqliteStateRepository["getScan"]> };
    const originalRequire = mutable.requireScan.bind(repository);
    let calls = 0;
    mutable.requireScan = (scanId) => {
      calls += 1;
      if (calls === 3) throw new Error("final decode failed");
      return originalRequire(scanId);
    };
    expect(() => repository.publishScan(bundleFor(classification))).toThrow(/final decode/u);
    const raw = openSqliteDatabase(path);
    expect(raw.prepare("SELECT stage FROM scans WHERE id = ?").get(scan.id)).toEqual({ stage: "saving" });
    expect(graphCounts(raw)).toEqual({ issues: 0, findings: 0, scan_findings: 0, triage_results: 0, remediation_results: 0 });
    raw.close();
    await repository.close();
  });
});

describe("completed scan queries and corruption boundaries", () => {
  it("uses null counts before completion, 0/0 without a completed scan, and gates issue resources", async () => {
    const repository = await repositoryAt(await pathFor());
    const project = await completedProject(repository, "gating");
    expect(repository.getProjectResource(project.id)).toMatchObject({ latestCompletedScanId: null, counts: { newCount: 0, openCount: 0 } });
    const scan = await savingScan(repository, project.id);
    expect(repository.getScanResource(project.id, scan.id)).toMatchObject({ newCount: null, openCount: null });
    expect(() => repository.listVisibleIssues(project.id, scan.id)).toThrow(/completed/u);
    await repository.close();
  });

  it("rejects ownership mismatches and contract-corrupt rows on read", async () => {
    const path = await pathFor();
    const repository = await repositoryAt(path);
    const first = await completedProject(repository, "owner-one");
    const second = await completedProject(repository, "owner-two");
    const scan = await savingScan(repository, first.id);
    expect(() => repository.classifyScan(second.id, scan.id, [])).toThrow(/belong/u);

    const raw = new DatabaseSync(path);
    raw.exec("PRAGMA ignore_check_constraints = ON");
    raw.prepare(`INSERT INTO projects (name, repository_url, stage, security_model, error, created_at) VALUES ('Corrupt', 'not-a-url', 'queued', NULL, NULL, ?)`)
      .run(createdAt);
    raw.close();
    expect(() => repository.listProjects()).toThrow();
    await repository.close();
  });

  it("returns no source data for cross-project, cross-scan, issue, or finding ownership", async () => {
    const repository = await repositoryAt(await pathFor());
    const firstProject = await completedProject(repository, "source-owner-one");
    const secondProject = await completedProject(repository, "source-owner-two");
    const firstScan = await savingScan(repository, firstProject.id);
    repository.publishScan(bundleFor(repository.classifyScan(firstProject.id, firstScan.id, [
      evidence("owned", "owned"),
    ])));
    const visible = repository.listVisibleIssues(firstProject.id, firstScan.id);
    const issueId = visible.items[0]!.id;
    const findingId = repository.getVisibleIssue(firstProject.id, firstScan.id, issueId)!.findings[0]!.id;
    expect(repository.getVisibleFindingSourceData(firstProject.id, firstScan.id, issueId, findingId)).not.toBeNull();

    const emptyScan = await savingScan(repository, firstProject.id, laterAt);
    repository.publishScan(bundleFor(repository.classifyScan(firstProject.id, emptyScan.id, [])));
    const otherScan = await savingScan(repository, secondProject.id, laterAt);
    repository.publishScan(bundleFor(repository.classifyScan(secondProject.id, otherScan.id, [])));

    expect(repository.getVisibleFindingSourceData(secondProject.id, firstScan.id, issueId, findingId)).toBeNull();
    expect(repository.getVisibleFindingSourceData(firstProject.id, emptyScan.id, issueId, findingId)).toBeNull();
    expect(repository.getVisibleFindingSourceData(firstProject.id, firstScan.id, issueId + 999, findingId)).toBeNull();
    expect(repository.getVisibleFindingSourceData(firstProject.id, firstScan.id, issueId, findingId + 999)).toBeNull();
    expect(repository.getVisibleFindingSourceData(secondProject.id, otherScan.id, issueId, findingId)).toBeNull();
    await repository.close();
  });

  it.each([
    ["verdict", "verdict = 'Uncertain'"],
    ["severity", "severity = 'low'"],
    ["impact tags", "impact_tags = '[\"different\"]'"],
  ] as const)("rejects inconsistent persisted triage %s in lists, detail, scan counts, and project counts", async (_field, assignment) => {
    const path = await pathFor(`${_field.replace(" ", "-")}.sqlite`);
    const repository = await repositoryAt(path);
    const project = await completedProject(repository, "corrupt-triage");
    const scan = await savingScan(repository, project.id);
    repository.publishScan(bundleFor(repository.classifyScan(project.id, scan.id, [evidence("corrupt-triage", "one")])));
    const issueId = repository.listVisibleIssues(project.id, scan.id).items[0]!.id;

    const raw = new DatabaseSync(path);
    raw.exec("DROP TRIGGER triage_results_immutable");
    raw.exec("PRAGMA ignore_check_constraints = ON");
    raw.prepare(`UPDATE triage_results SET ${assignment} WHERE issue_id = ?`).run(issueId);
    raw.close();

    expect(() => repository.listVisibleIssues(project.id, scan.id)).toThrow();
    expect(() => repository.getVisibleIssue(project.id, scan.id, issueId)).toThrow();
    expect(() => repository.getScanResource(project.id, scan.id)).toThrow();
    expect(() => repository.getProjectResource(project.id)).toThrow();
    await repository.close();
  });

  it("rejects a corrupt latest completed scan in direct and project-resource reads", async () => {
    const path = await pathFor("corrupt-latest-scan.sqlite");
    const repository = await repositoryAt(path);
    const project = await completedProject(repository, "corrupt-latest-scan");
    const scan = await savingScan(repository, project.id);
    repository.publishScan(bundleFor(repository.classifyScan(project.id, scan.id, [])));

    const raw = new DatabaseSync(path);
    raw.exec("DROP TRIGGER scans_transition_guard");
    raw.exec("PRAGMA ignore_check_constraints = ON");
    raw.prepare("UPDATE scans SET commit_sha = 'bad' WHERE id = ?").run(scan.id);
    raw.close();

    expect(() => repository.getScan(project.id, scan.id)).toThrow();
    expect(() => repository.getProjectResource(project.id)).toThrow();
    expect(() => repository.listProjectResources()).toThrow();
    await repository.close();
  });

  it("maps lock timeouts to unavailable without lifecycle lies or partial creation", async () => {
    const path = await pathFor();
    const repository = await repositoryAt(path, { busyTimeoutMs: 20 });
    const project = await completedProject(repository, "locked-scan");
    const locker = openSqliteDatabase(path, { busyTimeoutMs: 20 });
    locker.exec("BEGIN IMMEDIATE");
    await expect(repository.createProject({ name: "Locked", repositoryUrl: "https://github.com/example/locked", createdAt })).rejects.toMatchObject({
      code: "unavailable", message: "State database is unavailable",
    });
    await expect(repository.createScan({ projectId: project.id, createdAt })).rejects.toMatchObject({
      code: "unavailable", message: "State database is unavailable",
    });
    locker.exec("ROLLBACK");
    expect(repository.listProjects()).toHaveLength(1);
    expect(repository.listScans(project.id)).toEqual([]);
    locker.close();
    await repository.close();
  });
});
