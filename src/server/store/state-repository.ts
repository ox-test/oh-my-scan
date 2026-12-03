import { createHash } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { z } from "zod";
import {
  canonicalRepositoryUrlSchema,
  issueMetadataSchema,
  normalizedFindingEvidenceStructuralSchema,
  projectSecurityModelSchema,
  type NormalizedFindingEvidence,
  type Project,
  type Scan,
} from "../../shared/domain.js";
import {
  issuesResponseSchema,
  projectResourceSchema,
  scanResourceSchema,
  selectedFindingSchema,
  type ProjectResource,
  type ScanResource,
} from "../../shared/api-contracts.js";
import {
  remediationOutputSchema,
  remediationResultSchema,
  tpTriageOutputSchema,
  triageOutputSchema,
  triageResultSchema,
  type RemediationOutput,
  type TriageOutput,
} from "../../shared/provider-contracts.js";
import { canonicalSarifHash, canonicalizeJson } from "../normalization.js";
import type { CreateProjectInput, CreateScanInput, PersistencePort } from "../ports.js";
import {
  evidenceProjectionSchema,
  processingFailureReasonSchema,
  publishScanBundleSchema,
  scanClassificationSchema,
  type ClassifiedIssue,
  type PersistedEvidenceProjector,
  type ProcessingFailureReason,
  type PublicationObserver,
  type PublishScanBundle,
  type ProjectTransition,
  type ScanTransition,
  type ScanClassification,
  type VisibleFindingSourceData,
  type VisibleIssueData,
} from "./contracts.js";
import { ScanEvidenceError, StateRepositoryError } from "./errors.js";
import {
  decodeFindingRow,
  decodeIssueRow,
  decodeProjectRow,
  decodeRemediationResultRow,
  decodeScanRow,
  decodeTriageResultRow,
  type DatabaseRow,
} from "./row-decoders.js";
import { openSqliteDatabase, type OpenSqliteOptions } from "./schema.js";

const createProjectInputSchema = z.object({
  name: z.string().trim().min(1).max(200),
  repositoryUrl: canonicalRepositoryUrlSchema,
  createdAt: z.string().datetime({ offset: true }),
}).strict();

const createScanInputSchema = z.object({
  projectId: z.number().int().positive().max(Number.MAX_SAFE_INTEGER),
  createdAt: z.string().datetime({ offset: true }),
}).strict();

const FAILURE_MESSAGES: Readonly<Record<ProcessingFailureReason, string>> = {
  repository_access_failed: "Repository access failed.",
  tool_unavailable: "Required analysis tool is unavailable.",
  timed_out: "Processing timed out.",
  invalid_output: "Analysis returned invalid output.",
  interrupted: "Processing was interrupted.",
  internal_error: "Internal processing failed.",
};

const projectTransitionSchema = z.discriminatedUnion("nextStage", [
  z.object({ expectedStage: z.literal("queued"), nextStage: z.literal("downloading") }).strict(),
  z.object({ expectedStage: z.literal("downloading"), nextStage: z.literal("identifying_security_model") }).strict(),
  z.object({ expectedStage: z.literal("identifying_security_model"), nextStage: z.literal("saving"), securityModel: projectSecurityModelSchema }).strict(),
  z.object({ expectedStage: z.literal("saving"), nextStage: z.literal("completed") }).strict(),
]);

const scanTransitions = [
  ["queued", "downloading"],
  ["downloading", "scanning"],
  ["scanning", "uploading_findings"],
  ["uploading_findings", "importing_project_data"],
  ["importing_project_data", "triaging"],
  ["triaging", "saving_triage_results"],
  ["saving_triage_results", "remediating"],
  ["remediating", "saving"],
] as const;

export interface RepositoryOptions extends OpenSqliteOptions {
  maxFindings?: number;
  evidenceProjector?: PersistedEvidenceProjector;
  publicationObserver?: PublicationObserver;
}

function asRows(value: unknown[]): DatabaseRow[] {
  return value as DatabaseRow[];
}

function metadataOf(evidence: NormalizedFindingEvidence) {
  return evidence.issueMetadata;
}

function sameMetadata(left: unknown, right: unknown): boolean {
  return canonicalizeJson(left) === canonicalizeJson(right);
}

function snapshotOf(value: unknown): string {
  return createHash("sha256").update(canonicalizeJson(value), "utf8").digest("hex");
}

function compareCodeUnits(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

function unavailableError(): StateRepositoryError {
  return new StateRepositoryError("unavailable", "State database is unavailable");
}

function isProjectUrlConflict(error: unknown): boolean {
  return error instanceof Error && error.message.includes("UNIQUE constraint failed: projects.repository_url");
}

function mapTriageResult(issueId: number, output: TriageOutput) {
  const parsed = triageOutputSchema.parse(output);
  if (parsed.reachability.verdict === "FP" || parsed.severity === null) {
    return triageResultSchema.parse({ issueId, verdict: "FP", severity: null, impactTags: null, result: parsed });
  }
  return triageResultSchema.parse({
    issueId,
    verdict: parsed.reachability.verdict,
    severity: parsed.severity.level,
    impactTags: parsed.severity.impactTags,
    result: parsed,
  });
}

function mapRemediationResult(findingId: number, output: RemediationOutput) {
  const parsed = remediationOutputSchema.parse(output);
  return remediationResultSchema.parse({ findingId, outcome: parsed.outcome, result: parsed });
}

export class SqliteStateRepository implements PersistencePort {
  private database: DatabaseSync | undefined;
  private readonly maxFindings: number;

  constructor(
    private readonly databasePath: string,
    private readonly options: RepositoryOptions = {},
  ) {
    this.maxFindings = z.number().int().positive().max(100_000).parse(options.maxFindings ?? 10_000);
  }

  async open(): Promise<void> {
    if (this.database !== undefined) return;
    this.database = openSqliteDatabase(this.databasePath, { busyTimeoutMs: this.options.busyTimeoutMs });
  }

  async close(): Promise<void> {
    this.database?.close();
    this.database = undefined;
  }

  private db(): DatabaseSync {
    if (this.database === undefined) throw new StateRepositoryError("closed", "State repository is closed");
    return this.database;
  }

  async createProject(input: CreateProjectInput): Promise<Project> {
    const value = createProjectInputSchema.parse(input);
    const database = this.db();
    try {
      const result = database.prepare(`
        INSERT INTO projects (name, repository_url, stage, security_model, error, created_at)
        VALUES (?, ?, 'queued', NULL, NULL, ?)
      `).run(value.name, value.repositoryUrl, value.createdAt);
      return this.requireProject(Number(result.lastInsertRowid));
    } catch (error) {
      if (isProjectUrlConflict(error)) throw new StateRepositoryError("conflict", "Project repository already exists");
      if (error instanceof StateRepositoryError) throw error;
      throw unavailableError();
    }
  }

  retryProjectOnboarding(projectId: number): Project {
    const id = z.number().int().positive().max(Number.MAX_SAFE_INTEGER).parse(projectId);
    const result = this.db().prepare(`
      UPDATE projects
      SET stage = 'queued', security_model = NULL, error = NULL
      WHERE id = ? AND stage = 'failed'
    `).run(id);
    if (Number(result.changes) !== 1) {
      if (this.getProject(id) === null) throw new StateRepositoryError("not_found", "Project was not found");
      throw new StateRepositoryError("invalid_state", "Only failed project onboarding can be retried");
    }
    return this.requireProject(id);
  }

  async createScan(input: CreateScanInput): Promise<Scan> {
    const value = createScanInputSchema.parse(input);
    const project = this.getProject(value.projectId);
    if (project === null) throw new StateRepositoryError("not_found", "Project was not found");
    if (project.stage !== "completed") {
      throw new StateRepositoryError("invalid_state", "Scan can be created only for a completed project");
    }
    const database = this.db();
    try {
      const result = database.prepare(`
        INSERT INTO scans (project_id, commit_sha, stage, error, created_at)
        VALUES (?, NULL, 'queued', NULL, ?)
      `).run(value.projectId, value.createdAt);
      return this.requireScan(Number(result.lastInsertRowid));
    } catch (error) {
      if (error instanceof StateRepositoryError) throw error;
      throw unavailableError();
    }
  }

  getProject(projectId: number): Project | null {
    const row = this.db().prepare("SELECT * FROM projects WHERE id = ?").get(projectId);
    return row === undefined ? null : decodeProjectRow(row as DatabaseRow);
  }

  private requireProject(projectId: number): Project {
    const value = this.getProject(projectId);
    if (value === null) throw new StateRepositoryError("not_found", "Project was not found");
    return value;
  }

  listProjects(): Project[] {
    return asRows(this.db().prepare("SELECT * FROM projects ORDER BY id").all()).map(decodeProjectRow);
  }

  getScan(projectId: number, scanId: number): Scan | null {
    const row = this.db().prepare("SELECT * FROM scans WHERE id = ? AND project_id = ?").get(scanId, projectId);
    return row === undefined ? null : decodeScanRow(row as DatabaseRow);
  }

  private requireScan(scanId: number): Scan {
    const row = this.db().prepare("SELECT * FROM scans WHERE id = ?").get(scanId);
    if (row === undefined) throw new StateRepositoryError("not_found", "Scan was not found");
    return decodeScanRow(row as DatabaseRow);
  }

  listScans(projectId: number): Scan[] {
    return asRows(this.db().prepare("SELECT * FROM scans WHERE project_id = ? ORDER BY id DESC").all(projectId)).map(decodeScanRow);
  }

  advanceProject(projectId: number, transition: ProjectTransition): Project {
    const value = projectTransitionSchema.parse(transition);
    const database = this.db();
    const result = value.nextStage === "saving"
      ? database.prepare("UPDATE projects SET stage = ?, security_model = ? WHERE id = ? AND stage = ?")
        .run(value.nextStage, JSON.stringify(value.securityModel), projectId, value.expectedStage)
      : database.prepare("UPDATE projects SET stage = ? WHERE id = ? AND stage = ?")
        .run(value.nextStage, projectId, value.expectedStage);
    if (Number(result.changes) !== 1) throw new StateRepositoryError("invalid_state", "Project stage changed concurrently or is invalid");
    return this.requireProject(projectId);
  }

  failProject(projectId: number, reason: ProcessingFailureReason): Project {
    const message = FAILURE_MESSAGES[processingFailureReasonSchema.parse(reason)];
    const result = this.db().prepare(`
      UPDATE projects SET stage = 'failed', error = ?
      WHERE id = ? AND stage NOT IN ('completed', 'failed')
    `).run(message, projectId);
    if (Number(result.changes) !== 1) throw new StateRepositoryError("invalid_state", "Project cannot be failed from its current state");
    return this.requireProject(projectId);
  }

  advanceScan(scanId: number, transition: ScanTransition): Scan {
    const pair = scanTransitions.find(([expected, next]) => expected === transition.expectedStage && next === transition.nextStage);
    if (pair === undefined) throw new StateRepositoryError("validation", "Invalid scan stage transition");
    const database = this.db();
    let result;
    if (transition.nextStage === "scanning") {
      const sha = z.string().regex(/^[0-9a-f]{40}$/u).parse(transition.commitSha);
      result = database.prepare("UPDATE scans SET stage = ?, commit_sha = ? WHERE id = ? AND stage = ?")
        .run(transition.nextStage, sha, scanId, transition.expectedStage);
    } else {
      result = database.prepare("UPDATE scans SET stage = ? WHERE id = ? AND stage = ?")
        .run(transition.nextStage, scanId, transition.expectedStage);
    }
    if (Number(result.changes) !== 1) throw new StateRepositoryError("invalid_state", "Scan stage changed concurrently or is invalid");
    return this.requireScan(scanId);
  }

  failScan(scanId: number, reason: ProcessingFailureReason): Scan {
    const message = FAILURE_MESSAGES[processingFailureReasonSchema.parse(reason)];
    const result = this.db().prepare(`
      UPDATE scans SET stage = 'failed', error = ?
      WHERE id = ? AND stage NOT IN ('completed', 'failed')
    `).run(message, scanId);
    if (Number(result.changes) !== 1) throw new StateRepositoryError("invalid_state", "Scan cannot be failed from its current state");
    return this.requireScan(scanId);
  }

  listRecoverableProjects(): Project[] {
    return asRows(this.db().prepare("SELECT * FROM projects WHERE stage NOT IN ('completed', 'failed') ORDER BY id").all()).map(decodeProjectRow);
  }

  listRecoverableScans(): Scan[] {
    return asRows(this.db().prepare("SELECT * FROM scans WHERE stage NOT IN ('completed', 'failed') ORDER BY id").all()).map(decodeScanRow);
  }

  classifyScan(projectId: number, scanId: number, evidenceInput: readonly NormalizedFindingEvidence[]): ScanClassification {
    const database = this.db();
    const scan = this.requireScan(scanId);
    if (scan.projectId !== projectId) throw new StateRepositoryError("ownership", "Scan does not belong to project");
    if (scan.stage === "completed" || scan.stage === "failed") throw new StateRepositoryError("invalid_state", "Terminal scans cannot be classified");
    if (evidenceInput.length > this.maxFindings) throw new ScanEvidenceError("finding_limit");

    const grouped = new Map<string, { metadata: z.infer<typeof issueMetadataSchema>; evidence: NormalizedFindingEvidence[] }>();
    for (const input of evidenceInput) {
      const parsedEvidence = normalizedFindingEvidenceStructuralSchema.safeParse(input);
      if (!parsedEvidence.success) throw new ScanEvidenceError("invalid_shape");
      const evidence = parsedEvidence.data;
      if (canonicalSarifHash(evidence.sarif) !== evidence.sarifHash) {
        throw new ScanEvidenceError("invalid_hash");
      }
      const current = grouped.get(evidence.fingerprint);
      if (current === undefined) {
        grouped.set(evidence.fingerprint, { metadata: metadataOf(evidence), evidence: [evidence] });
      } else {
        if (!sameMetadata(current.metadata, metadataOf(evidence))) {
          throw new ScanEvidenceError("metadata_conflict");
        }
        const duplicate = current.evidence.find(({ sarifHash }) => sarifHash === evidence.sarifHash);
        if (duplicate === undefined) current.evidence.push(evidence);
        else if (!sameMetadata(
          { primaryLocation: duplicate.primaryLocation, trace: duplicate.trace ?? [] },
          { primaryLocation: evidence.primaryLocation, trace: evidence.trace ?? [] },
        )) {
          throw new ScanEvidenceError("location_conflict");
        }
      }
    }

    const issues: ClassifiedIssue[] = [];
    for (const [fingerprint, group] of [...grouped.entries()].sort(([left], [right]) => compareCodeUnits(left, right))) {
      const issueRow = database.prepare("SELECT * FROM issues WHERE project_id = ? AND fingerprint = ?").get(projectId, fingerprint);
      if (issueRow === undefined) {
        issues.push({
          fingerprint,
          metadata: group.metadata,
          issueId: null,
          triage: null,
          findings: group.evidence.sort((a, b) => compareCodeUnits(a.sarifHash, b.sarifHash)).map((evidence) => ({ evidence, findingId: null, remediation: null })),
        });
        continue;
      }

      const issue = decodeIssueRow(issueRow as DatabaseRow);
      if (!sameMetadata(group.metadata, { ruleId: issue.ruleId, cwe: issue.cwe, title: issue.title, description: issue.description })) {
        throw new ScanEvidenceError("immutable_metadata");
      }
      const triageRow = database.prepare("SELECT * FROM triage_results WHERE issue_id = ?").get(issue.id);
      if (triageRow === undefined) throw new StateRepositoryError("validation", "Published issue has no triage result");
      const triage = decodeTriageResultRow(triageRow as DatabaseRow);
      const findings = group.evidence.sort((a, b) => compareCodeUnits(a.sarifHash, b.sarifHash)).map((evidence) => {
        const findingRow = database.prepare("SELECT * FROM findings WHERE issue_id = ? AND sarif_hash = ?").get(issue.id, evidence.sarifHash);
        if (findingRow === undefined) return { evidence, findingId: null, remediation: null };
        const finding = decodeFindingRow(findingRow as DatabaseRow);
        const remediationRow = database.prepare("SELECT * FROM remediation_results WHERE finding_id = ?").get(finding.id);
        const remediation = remediationRow === undefined ? null : decodeRemediationResultRow(remediationRow as DatabaseRow);
        if (triage.verdict === "TP" && remediation === null) {
          throw new StateRepositoryError("validation", "Published TP finding has no remediation result");
        }
        return { evidence, findingId: finding.id, remediation };
      });
      issues.push({ fingerprint, metadata: group.metadata, issueId: issue.id, triage, findings });
    }

    const snapshotBody = {
      projectId,
      scanId,
      issues: issues.map((issue) => ({
        fingerprint: issue.fingerprint,
        metadata: issue.metadata,
        issueId: issue.issueId,
        triage: issue.triage,
        findings: issue.findings.map(({ evidence, findingId, remediation: persistedRemediation }) => ({
          evidence,
          findingId,
          remediation: persistedRemediation,
        })),
      })),
    };
    return scanClassificationSchema.parse({ projectId, scanId, snapshot: snapshotOf(snapshotBody), issues });
  }

  publishScan(bundleInput: PublishScanBundle): Scan {
    const bundle = publishScanBundleSchema.parse(bundleInput);
    const database = this.db();
    let completedScan: Scan | undefined;
    database.exec("BEGIN IMMEDIATE");
    try {
      const scan = this.requireScan(bundle.classification.scanId);
      if (scan.projectId !== bundle.classification.projectId || scan.stage !== "saving") {
        throw new StateRepositoryError("invalid_state", "Scan is not ready for publication");
      }
      const evidence = bundle.classification.issues.flatMap((issue) => issue.findings.map(({ evidence: finding }) => finding));
      const current = this.classifyScan(bundle.classification.projectId, bundle.classification.scanId, evidence);
      if (current.snapshot !== bundle.classification.snapshot) {
        throw new StateRepositoryError("conflict", "Scan classification is stale");
      }

      const triageDrafts = new Map(bundle.triage.map((item) => [item.fingerprint, item]));
      if (triageDrafts.size !== bundle.triage.length) throw new StateRepositoryError("validation", "Duplicate triage output");
      const remediationDrafts = new Map(bundle.remediation.map((item) => [`${item.fingerprint}\u0000${item.sarifHash}`, item.output]));
      if (remediationDrafts.size !== bundle.remediation.length) throw new StateRepositoryError("validation", "Duplicate remediation output");

      const issueIds = new Map<string, number>();
      const findingIds = new Map<string, number>();
      const effectiveTriage = new Map<string, ReturnType<typeof mapTriageResult>>();

      for (const issue of current.issues) {
        let issueId = issue.issueId;
        if (issueId === null) {
          const result = database.prepare(`
            INSERT INTO issues (project_id, fingerprint, first_seen_scan_id, rule_id, cwe, title, description, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
          `).run(current.projectId, issue.fingerprint, current.scanId, issue.metadata.ruleId, issue.metadata.cwe, issue.metadata.title, issue.metadata.description, bundle.createdAt);
          issueId = Number(result.lastInsertRowid);
          this.options.publicationObserver?.after("issue");
        }
        issueIds.set(issue.fingerprint, issueId);
        for (const finding of issue.findings) {
          let findingId = finding.findingId;
          if (findingId === null) {
            const result = database.prepare(`
              INSERT INTO findings (issue_id, sarif_hash, sarif, created_at)
              VALUES (?, ?, ?, ?)
            `).run(issueId, finding.evidence.sarifHash, canonicalizeJson(finding.evidence.sarif), bundle.createdAt);
            findingId = Number(result.lastInsertRowid);
            this.options.publicationObserver?.after("finding");
          }
          findingIds.set(`${issue.fingerprint}\u0000${finding.evidence.sarifHash}`, findingId);
          database.prepare("INSERT INTO scan_findings (scan_id, finding_id) VALUES (?, ?)").run(current.scanId, findingId);
          this.options.publicationObserver?.after("registration");
        }
      }

      for (const issue of current.issues) {
        const issueId = issueIds.get(issue.fingerprint)!;
        if (issue.issueId === null) {
          const draft = triageDrafts.get(issue.fingerprint);
          if (draft === undefined) throw new StateRepositoryError("validation", "New issue requires one triage output");
          const expectedHashes = issue.findings.map(({ evidence }) => evidence.sarifHash).sort(compareCodeUnits);
          const suppliedHashes = [...draft.findingSarifHashes].sort(compareCodeUnits);
          if (new Set(suppliedHashes).size !== suppliedHashes.length || canonicalizeJson(suppliedHashes) !== canonicalizeJson(expectedHashes)) {
            throw new StateRepositoryError("validation", "Triage must cover every first-seen finding exactly once");
          }
          const result = mapTriageResult(issueId, draft.output);
          database.prepare(`
            INSERT INTO triage_results (issue_id, verdict, severity, impact_tags, result)
            VALUES (?, ?, ?, ?, ?)
          `).run(result.issueId, result.verdict, result.severity, result.impactTags === null ? null : JSON.stringify(result.impactTags), JSON.stringify(result.result));
          effectiveTriage.set(issue.fingerprint, result);
          triageDrafts.delete(issue.fingerprint);
          this.options.publicationObserver?.after("triage");
        } else {
          effectiveTriage.set(issue.fingerprint, issue.triage!);
        }
      }
      if (triageDrafts.size !== 0) throw new StateRepositoryError("validation", "Triage output does not belong to a new issue");

      for (const issue of current.issues) {
        const triage = effectiveTriage.get(issue.fingerprint)!;
        for (const finding of issue.findings) {
          const key = `${issue.fingerprint}\u0000${finding.evidence.sarifHash}`;
          const output = remediationDrafts.get(key);
          const requiresRemediation = finding.findingId === null && triage.verdict === "TP";
          if (requiresRemediation && output === undefined) {
            throw new StateRepositoryError("validation", "New TP finding requires remediation");
          }
          if (!requiresRemediation && output !== undefined) {
            throw new StateRepositoryError("validation", "Remediation is allowed only for new TP findings");
          }
          if (output !== undefined) {
            const findingId = findingIds.get(key)!;
            const result = mapRemediationResult(findingId, output);
            database.prepare("INSERT INTO remediation_results (finding_id, outcome, result) VALUES (?, ?, ?)")
              .run(result.findingId, result.outcome, JSON.stringify(result.result));
            remediationDrafts.delete(key);
            this.options.publicationObserver?.after("remediation");
          }
        }
      }
      if (remediationDrafts.size !== 0) throw new StateRepositoryError("validation", "Remediation output does not belong to a finding");

      const completion = database.prepare("UPDATE scans SET stage = 'completed' WHERE id = ? AND stage = 'saving'").run(current.scanId);
      if (Number(completion.changes) !== 1) throw new StateRepositoryError("conflict", "Scan completion lost a state race");
      this.options.publicationObserver?.after("complete");
      completedScan = this.requireScan(current.scanId);
      database.exec("COMMIT");
    } catch (error) {
      if (database.isTransaction) database.exec("ROLLBACK");
      throw error;
    }
    return completedScan!;
  }

  getProjectResource(projectId: number): ProjectResource | null {
    const project = this.getProject(projectId);
    if (project === null) return null;
    const latestRow = this.db().prepare("SELECT * FROM scans WHERE project_id = ? AND stage = 'completed' ORDER BY id DESC LIMIT 1").get(projectId);
    const latest = latestRow === undefined ? null : decodeScanRow(latestRow as DatabaseRow);
    const counts = latest === null ? { newCount: 0, openCount: 0 } : this.visibleCounts(latest.id);
    return projectResourceSchema.parse({
      project: {
        id: project.id,
        name: project.name,
        repositoryUrl: project.repositoryUrl,
        stage: project.stage,
        error: project.error,
        createdAt: project.createdAt,
      },
      latestCompletedScanId: latest?.id ?? null,
      counts,
    });
  }

  listProjectResources(): ProjectResource[] {
    return this.listProjects().map(({ id }) => this.getProjectResource(id)!);
  }

  private visibleIssueStates(scanId: number, projectId?: number) {
    const rows = this.db().prepare(`
      SELECT issues.id AS issue_id, MIN(findings.id) AS primary_finding_id
      FROM scan_findings
      JOIN findings ON findings.id = scan_findings.finding_id
      JOIN issues ON issues.id = findings.issue_id
      WHERE scan_findings.scan_id = ?
        AND (? IS NULL OR issues.project_id = ?)
      GROUP BY issues.id
      ORDER BY issues.id
    `).all(scanId, projectId ?? null, projectId ?? null) as Array<{ issue_id: number; primary_finding_id: number }>;
    return rows.map((row) => {
      const issueRow = this.db().prepare("SELECT * FROM issues WHERE id = ?").get(row.issue_id);
      const triageRow = this.db().prepare("SELECT * FROM triage_results WHERE issue_id = ?").get(row.issue_id);
      if (issueRow === undefined || triageRow === undefined) {
        throw new StateRepositoryError("validation", "Published issue graph is incomplete");
      }
      return {
        issue: decodeIssueRow(issueRow as DatabaseRow),
        triage: decodeTriageResultRow(triageRow as DatabaseRow),
        primaryFindingId: row.primary_finding_id,
      };
    });
  }

  private visibleCounts(scanId: number) {
    const rows = this.visibleIssueStates(scanId).filter(({ triage }) => triage.verdict === "TP");
    return {
      newCount: rows.filter(({ issue }) => issue.firstSeenScanId === scanId).length,
      openCount: rows.filter(({ issue }) => issue.firstSeenScanId !== scanId).length,
    };
  }

  getScanResource(projectId: number, scanId: number): ScanResource | null {
    const scan = this.getScan(projectId, scanId);
    if (scan === null) return null;
    const counts = scan.stage === "completed" ? this.visibleCounts(scan.id) : { newCount: null, openCount: null };
    return scanResourceSchema.parse({ scan, ...counts });
  }

  listScanResources(projectId: number): ScanResource[] {
    return this.listScans(projectId).map(({ id }) => this.getScanResource(projectId, id)!);
  }

  listVisibleIssues(projectId: number, scanId: number) {
    const scan = this.getScan(projectId, scanId);
    if (scan === null) throw new StateRepositoryError("not_found", "Scan was not found");
    if (scan.stage !== "completed") throw new StateRepositoryError("invalid_state", "Issues require a completed scan");
    const rows = this.visibleIssueStates(scanId, projectId)
      .filter(({ triage }) => triage.verdict === "TP")
      .sort((left, right) => {
        const severityOrder = ["critical", "high", "medium", "low", "info"];
        return severityOrder.indexOf(left.triage.severity!) - severityOrder.indexOf(right.triage.severity!)
          || left.issue.id - right.issue.id;
      });
    const items = rows.map(({ issue, triage, primaryFindingId }) => {
      const findingRow = this.db().prepare("SELECT * FROM findings WHERE id = ?").get(primaryFindingId)! as DatabaseRow;
      const finding = decodeFindingRow(findingRow);
      const projection = this.projectEvidence(finding.sarif);
      const result = tpTriageOutputSchema.parse(triage.result);
      return {
        id: issue.id,
        ruleId: issue.ruleId,
        cwe: issue.cwe,
        title: issue.title,
        description: issue.description,
        status: issue.firstSeenScanId === scanId ? "new" as const : "open" as const,
        severity: result.severity.level,
        severityConfidence: result.severity.confidence,
        impactTags: result.severity.impactTags,
        primaryLocation: projection.primaryLocation,
      };
    });
    const counts = this.visibleCounts(scanId);
    const availableImpactTags = [...new Set(items.flatMap(({ impactTags }) => impactTags))].sort();
    return issuesResponseSchema.parse({ scanStage: "completed", projectId, scanId, counts, availableImpactTags, filteredCount: items.length, items });
  }

  getVisibleIssue(projectId: number, scanId: number, issueId: number): VisibleIssueData | null {
    const list = this.listVisibleIssues(projectId, scanId);
    const summary = list.items.find(({ id }) => id === issueId);
    if (summary === undefined) return null;
    const scan = this.getScan(projectId, scanId)!;
    if (scan.stage !== "completed") return null;
    const triageRow = this.db().prepare("SELECT * FROM triage_results WHERE issue_id = ?").get(issueId);
    if (triageRow === undefined) return null;
    const triage = decodeTriageResultRow(triageRow as DatabaseRow);
    if (triage.verdict !== "TP") return null;
    const result = tpTriageOutputSchema.parse(triage.result);
    const findingRows = asRows(this.db().prepare(`
      SELECT findings.*
      FROM findings JOIN scan_findings ON scan_findings.finding_id = findings.id
      WHERE findings.issue_id = ? AND scan_findings.scan_id = ?
      ORDER BY findings.id
    `).all(issueId, scanId));
    const findings = findingRows.map((row) => {
      const finding = decodeFindingRow(row);
      const remediationRow = this.db().prepare("SELECT * FROM remediation_results WHERE finding_id = ?").get(finding.id);
      if (remediationRow === undefined) throw new StateRepositoryError("validation", "Visible finding has no remediation");
      const remediation = decodeRemediationResultRow(remediationRow as DatabaseRow);
      const projection = this.projectEvidence(finding.sarif);
      return selectedFindingSchema.parse({
        id: finding.id,
        sarifHash: finding.sarifHash,
        primaryLocation: projection.primaryLocation,
        trace: projection.trace ?? [],
        remediation: remediation.result,
      });
    });
    const publicTriage = {
      reachability: {
        confidence: result.reachability.confidence,
        rationale: result.reachability.rationale,
        evidence: result.reachability.evidence,
        relevantCodeLocations: result.reachability.relevantCodeLocations,
        prerequisites: result.reachability.prerequisites,
      },
      severity: result.severity,
    };
    return { projectId, scanId, commitSha: scan.commitSha, issue: summary, triage: publicTriage, findings };
  }

  getVisibleFindingSourceData(
    projectId: number,
    scanId: number,
    issueId: number,
    findingId: number,
  ): VisibleFindingSourceData | null {
    const scan = this.getScan(projectId, scanId);
    if (scan === null) return null;
    if (scan.stage !== "completed") {
      throw new StateRepositoryError("invalid_state", "Source requires a completed scan");
    }
    const visible = this.getVisibleIssue(projectId, scanId, issueId);
    if (visible === null || !visible.findings.some(({ id }) => id === findingId)) return null;
    const project = this.getProject(projectId);
    if (project === null) return null;
    const issueRow = this.db().prepare("SELECT * FROM issues WHERE id = ? AND project_id = ?").get(issueId, projectId);
    const findingRow = this.db().prepare("SELECT * FROM findings WHERE id = ? AND issue_id = ?").get(findingId, issueId);
    if (issueRow === undefined || findingRow === undefined) return null;
    const issue = decodeIssueRow(issueRow as DatabaseRow);
    const finding = decodeFindingRow(findingRow as DatabaseRow);
    const projection = this.projectEvidence(finding.sarif);
    const evidence = normalizedFindingEvidenceStructuralSchema.parse({
      fingerprint: issue.fingerprint,
      sarif: finding.sarif,
      sarifHash: finding.sarifHash,
      issueMetadata: {
        ruleId: issue.ruleId,
        cwe: issue.cwe,
        title: issue.title,
        description: issue.description,
      },
      primaryLocation: projection.primaryLocation,
      trace: projection.trace ?? [],
    });
    return { repositoryUrl: project.repositoryUrl, commitSha: visible.commitSha, evidence };
  }

  private projectEvidence(sarif: Record<string, unknown>) {
    if (this.options.evidenceProjector === undefined) throw new StateRepositoryError("validation", "Evidence projector is unavailable");
    return evidenceProjectionSchema.parse(this.options.evidenceProjector.project(sarif));
  }
}
