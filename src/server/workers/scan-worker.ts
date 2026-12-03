import { z } from "zod";
import type { ProjectSecurityModel, Scan } from "../../shared/domain.js";
import {
  remediationRequestSchema,
  remediationOutputSchema,
  tpTriageOutputSchema,
  triageRequestSchema,
  triageOutputSchema,
  type RemediationOutput,
  type TPTriageOutput,
  type TriageOutput,
} from "../../shared/provider-contracts.js";
import { CodexAnalysisError } from "../adapters/codex/errors.js";
import {
  REMEDIATION_SYSTEM_PROMPT,
  TRIAGE_SYSTEM_PROMPT,
  remediationUserPrompt,
  triageUserPrompt,
} from "../adapters/codex/prompts.js";
import { RepositorySourceError } from "../adapters/git/errors.js";
import { OpenGrepScannerError } from "../adapters/opengrep/errors.js";
import type {
  ClockPort,
  PersistencePort,
  RemediationAnalyzerPort,
  RepositorySourcePort,
  ScannerPort,
  SourceCheckout,
  SourceWorkspaceOwner,
  TriageAnalyzerPort,
} from "../ports.js";
import { ProcessRunError } from "../process/errors.js";
import type { ScanQueuePort } from "../scans/scan-service.js";
import type {
  ClassifiedIssue,
  FindingRemediationDraft,
  IssueTriageDraft,
  ProcessingFailureReason,
  ScanClassification,
} from "../store/contracts.js";
import { ScanEvidenceError, StateRepositoryError } from "../store/errors.js";
import { ScanWorkerError } from "./scan-worker-errors.js";

export type ScanWorkerPersistence = Pick<
  PersistencePort,
  | "advanceScan"
  | "classifyScan"
  | "failScan"
  | "getProject"
  | "getScan"
  | "listProjects"
  | "listRecoverableScans"
  | "listScans"
  | "publishScan"
>;

export interface ScanWorkerOptions {
  persistence: ScanWorkerPersistence;
  repositorySource: RepositorySourcePort;
  scanner: ScannerPort;
  triageAnalyzer: TriageAnalyzerPort;
  remediationAnalyzer: RemediationAnalyzerPort;
  clock: ClockPort;
  jobTimeoutMs: number;
  maxPromptBytes: number;
}

type AbortCause = "stop" | "timeout";

const SCAN_STAGES = [
  "queued",
  "downloading",
  "scanning",
  "uploading_findings",
  "importing_project_data",
  "triaging",
  "saving_triage_results",
  "remediating",
  "saving",
] as const;

function positiveSafeInteger(value: number): boolean {
  return Number.isSafeInteger(value) && value > 0;
}

function scannerFailure(error: OpenGrepScannerError): ProcessingFailureReason {
  if (error.code === "aborted") return "interrupted";
  if (["unavailable", "unsupported_version", "ruleset_test_failed", "invalid_ruleset"].includes(error.code)) {
    return "tool_unavailable";
  }
  return "invalid_output";
}

function failureReason(error: unknown, abortCause: AbortCause | undefined): ProcessingFailureReason {
  if (abortCause === "timeout" || (error instanceof ProcessRunError && error.code === "timed_out")) {
    return "timed_out";
  }
  if (abortCause === "stop") return "interrupted";
  if (error instanceof RepositorySourceError) {
    return error.code === "aborted" ? "interrupted" : "repository_access_failed";
  }
  if (error instanceof OpenGrepScannerError) return scannerFailure(error);
  if (error instanceof CodexAnalysisError) {
    if (error.code === "aborted") return "interrupted";
    if (error.code === "unavailable" || error.code === "unsupported_protocol") return "tool_unavailable";
    return "invalid_output";
  }
  if (error instanceof ProcessRunError) {
    if (error.code === "aborted" || error.code === "terminated") return "interrupted";
    if (error.code === "unavailable") return "tool_unavailable";
    return "invalid_output";
  }
  if (error instanceof ScanEvidenceError) return "invalid_output";
  if (error instanceof z.ZodError) return "internal_error";
  return "internal_error";
}

async function boundedCleanup(cleanup: () => Promise<void>, signal: AbortSignal): Promise<void> {
  const operation = cleanup();
  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (error?: unknown): void => {
      if (settled) return;
      settled = true;
      signal.removeEventListener("abort", onAbort);
      if (error === undefined) resolve();
      else reject(error);
    };
    const onAbort = (): void => finish(new RepositorySourceError("aborted"));
    signal.addEventListener("abort", onAbort, { once: true });
    if (signal.aborted) onAbort();
    operation.then(() => finish(), (error: unknown) => finish(error));
  });
}

function ensurePromptFits(developer: string, user: string, maximumBytes: number): void {
  const bytes = Buffer.byteLength(developer, "utf8") + Buffer.byteLength(user, "utf8");
  if (!Number.isSafeInteger(bytes) || bytes > maximumBytes) {
    throw new CodexAnalysisError("invalid_request");
  }
}

function parseAnalysisInput<T>(schema: z.ZodType<T>, input: unknown): T {
  const parsed = schema.safeParse(input);
  if (!parsed.success) throw new CodexAnalysisError("invalid_request");
  return parsed.data;
}

function parseAnalysisOutput<T>(schema: z.ZodType<T>, input: unknown): T {
  const parsed = schema.safeParse(input);
  if (!parsed.success) throw new CodexAnalysisError("analysis_failed");
  return parsed.data;
}

function triageOutputFor(
  issue: ClassifiedIssue,
  generated: ReadonlyMap<string, TriageOutput>,
): TriageOutput {
  const output = issue.triage?.result ?? generated.get(issue.fingerprint);
  if (output === undefined) throw new StateRepositoryError("validation", "Issue triage is unavailable");
  return output;
}

function safeTimestamp(clock: ClockPort): string {
  const value = clock.now().toISOString();
  if (!z.string().datetime({ offset: true }).safeParse(value).success) {
    throw new ScanWorkerError();
  }
  return value;
}

export class ScanWorker implements ScanQueuePort {
  private started = false;
  private wakeRequested = false;
  private loopPromise: Promise<void> | undefined;
  private activeController: AbortController | undefined;
  private activeAbortCause: AbortCause | undefined;
  private loopFailure: ScanWorkerError | undefined;
  private scavengeRequired = true;
  private readiness: Promise<void> | undefined;
  private resolveReadiness: (() => void) | undefined;
  private rejectReadiness: ((error: ScanWorkerError) => void) | undefined;
  private forceStopped = false;

  constructor(private readonly options: ScanWorkerOptions) {
    if (
      !positiveSafeInteger(options.jobTimeoutMs)
      || !positiveSafeInteger(options.maxPromptBytes)
    ) {
      throw new ScanWorkerError();
    }
  }

  start(): void {
    if (this.started) return;
    this.started = true;
    this.loopFailure = undefined;
    this.scavengeRequired = true;
    this.forceStopped = false;
    this.readiness = new Promise<void>((resolve, reject) => {
      this.resolveReadiness = resolve;
      this.rejectReadiness = reject;
    });
    void this.readiness.catch(() => undefined);
    this.wakeRequested = true;
    this.schedule();
  }

  /** Resolves after startup scavenging and the first durable-queue discovery. */
  ready(): Promise<void> {
    if (!this.started || this.readiness === undefined) return Promise.reject(new ScanWorkerError());
    return this.readiness;
  }

  notify(): void {
    this.wakeRequested = true;
    this.schedule();
  }

  async drain(): Promise<void> {
    if (!this.started) throw new ScanWorkerError();
    this.notify();
    while (true) {
      const active = this.loopPromise;
      if (active !== undefined) await active;
      if (this.loopFailure !== undefined) throw this.loopFailure;
      if (!this.started) return;
      let recoverable: Scan[];
      try {
        recoverable = this.options.persistence.listRecoverableScans();
      } catch {
        throw new ScanWorkerError();
      }
      if (recoverable.length === 0 && this.loopPromise === undefined) return;
      this.notify();
    }
  }

  async stop(): Promise<void> {
    if (!this.started && this.loopPromise === undefined) return;
    this.started = false;
    this.wakeRequested = false;
    if (this.activeController !== undefined) {
      this.activeAbortCause ??= "stop";
      this.activeController.abort();
    }
    await this.loopPromise;
    if (this.resolveReadiness !== undefined) this.rejectReady(new ScanWorkerError());
  }

  /** Deadline fallback: synchronously prevents every future persistence write. */
  forceStop(): void {
    this.started = false;
    this.wakeRequested = false;
    this.forceStopped = true;
    this.rejectReady(new ScanWorkerError());
    if (this.activeController !== undefined) {
      this.activeAbortCause ??= "stop";
      this.activeController.abort();
    }
  }

  private schedule(): void {
    if (!this.started || this.loopPromise !== undefined) return;
    const run = this.runLoop().catch(() => {
      const failure = new ScanWorkerError();
      this.loopFailure = failure;
      this.rejectReady(failure);
    });
    const settled = run.finally(() => {
      if (this.loopPromise === settled) this.loopPromise = undefined;
      if (this.started && this.wakeRequested) this.schedule();
    });
    this.loopPromise = settled;
  }

  private async runLoop(): Promise<void> {
    if (this.scavengeRequired) {
      this.scavengeRequired = false;
      await this.scavengeTerminalWorkspaces();
      if (!this.started || this.forceStopped) return;
    }
    while (this.started) {
      this.wakeRequested = false;
      const scans = this.options.persistence.listRecoverableScans();
      this.markReady();
      if (scans.length === 0) return;
      for (const scan of scans) {
        if (!this.started) return;
        await this.processScan(scan.projectId, scan.id);
      }
    }
  }

  private markReady(): void {
    this.resolveReadiness?.();
    this.resolveReadiness = undefined;
    this.rejectReadiness = undefined;
  }

  private rejectReady(error: ScanWorkerError): void {
    this.rejectReadiness?.(error);
    this.resolveReadiness = undefined;
    this.rejectReadiness = undefined;
  }

  private async processScan(projectId: number, scanId: number): Promise<void> {
    const controller = new AbortController();
    this.activeController = controller;
    this.activeAbortCause = undefined;
    const timer = setTimeout(() => {
      this.activeAbortCause ??= "timeout";
      controller.abort();
    }, this.options.jobTimeoutMs);
    timer.unref();
    const workspace: SourceWorkspaceOwner = { kind: "scan_processing", scanId };
    let checkout: SourceCheckout | undefined;
    let primaryFailure: unknown;
    let publication: { classification: ScanClassification; triage: IssueTriageDraft[]; remediation: FindingRemediationDraft[] } | undefined;

    try {
      await boundedCleanup(
        () => this.options.repositorySource.cleanupWorkspace(workspace, controller.signal),
        controller.signal,
      );
      if (this.forceStopped) return;
      const project = this.options.persistence.getProject(projectId);
      if (project?.stage !== "completed" || project.securityModel === null) {
        throw new StateRepositoryError("invalid_state", "Scan project is not completed");
      }
      let scan = this.options.persistence.getScan(projectId, scanId);
      if (scan === null || scan.stage === "completed" || scan.stage === "failed") {
        throw new StateRepositoryError("invalid_state", "Scan queue item is unavailable");
      }
      if (scan.stage === "queued") {
        scan = this.options.persistence.advanceScan(scanId, {
          expectedStage: "queued",
          nextStage: "downloading",
        });
      }
      if (scan.stage === "downloading") {
        const commitSha = await this.options.repositorySource.resolveDefaultCommit(
          project.repositoryUrl,
          workspace,
          controller.signal,
        );
        if (this.forceStopped) return;
        scan = this.options.persistence.advanceScan(scanId, {
          expectedStage: "downloading",
          nextStage: "scanning",
          commitSha,
        });
      }
      if (scan.commitSha === null || !SCAN_STAGES.includes(scan.stage as typeof SCAN_STAGES[number])) {
        throw new StateRepositoryError("invalid_state", "Scan recovery stage is invalid");
      }

      checkout = await this.options.repositorySource.materializeCommit(
        project.repositoryUrl,
        scan.commitSha,
        workspace,
        controller.signal,
      );
      if (this.forceStopped) return;
      const evidence = await this.options.scanner.scan(checkout, controller.signal);
      if (this.forceStopped) return;
      if (scan.stage === "scanning") {
        scan = this.options.persistence.advanceScan(scanId, {
          expectedStage: "scanning",
          nextStage: "uploading_findings",
        });
      }
      const classification = this.options.persistence.classifyScan(projectId, scanId, evidence);
      if (scan.stage === "uploading_findings") {
        scan = this.options.persistence.advanceScan(scanId, {
          expectedStage: "uploading_findings",
          nextStage: "importing_project_data",
        });
      }
      if (scan.stage === "importing_project_data") {
        scan = this.options.persistence.advanceScan(scanId, {
          expectedStage: "importing_project_data",
          nextStage: "triaging",
        });
      }

      const triage = await this.buildTriageDrafts(
        classification,
        project.securityModel,
        checkout,
        controller.signal,
      );
      if (this.forceStopped) return;
      if (scan.stage === "triaging") {
        scan = this.options.persistence.advanceScan(scanId, {
          expectedStage: "triaging",
          nextStage: "saving_triage_results",
        });
      }
      if (scan.stage === "saving_triage_results") {
        scan = this.options.persistence.advanceScan(scanId, {
          expectedStage: "saving_triage_results",
          nextStage: "remediating",
        });
      }

      const remediation = await this.buildRemediationDrafts(
        classification,
        triage.outputs,
        checkout,
        controller.signal,
      );
      if (this.forceStopped) return;
      if (scan.stage === "remediating") {
        scan = this.options.persistence.advanceScan(scanId, {
          expectedStage: "remediating",
          nextStage: "saving",
        });
      }
      if (scan.stage !== "saving") {
        throw new StateRepositoryError("invalid_state", "Scan did not reach publication stage");
      }
      publication = { classification, triage: triage.drafts, remediation };
    } catch (error) {
      primaryFailure = error;
    }

    const primaryReason = primaryFailure === undefined
      ? undefined
      : failureReason(primaryFailure, this.activeAbortCause);
    let cleanupFailure: unknown;
    if (checkout !== undefined) {
      try {
        await boundedCleanup(() => checkout.cleanup(controller.signal), controller.signal);
      } catch (error) {
        cleanupFailure = error;
      }
    }

    try {
      if (this.forceStopped) return;
      if (primaryReason !== undefined) {
        await this.recordFailure(projectId, scanId, primaryReason);
      } else if (cleanupFailure !== undefined || controller.signal.aborted || publication === undefined) {
        await this.recordFailure(
          projectId,
          scanId,
          failureReason(cleanupFailure ?? new RepositorySourceError("aborted"), this.activeAbortCause),
        );
      } else {
        try {
          this.options.persistence.publishScan({
            ...publication,
            createdAt: safeTimestamp(this.options.clock),
          });
        } catch (error) {
          await this.recordFailure(projectId, scanId, failureReason(error, this.activeAbortCause));
        }
      }
    } finally {
      clearTimeout(timer);
      if (this.activeController === controller) {
        this.activeController = undefined;
        this.activeAbortCause = undefined;
      }
    }
  }

  private async buildTriageDrafts(
    classification: ScanClassification,
    securityModel: ProjectSecurityModel,
    checkout: SourceCheckout,
    signal: AbortSignal,
  ): Promise<{ drafts: IssueTriageDraft[]; outputs: Map<string, TriageOutput> }> {
    const drafts: IssueTriageDraft[] = [];
    const outputs = new Map<string, TriageOutput>();
    for (const issue of classification.issues) {
      if (issue.issueId !== null) continue;
      const request = parseAnalysisInput(triageRequestSchema, {
        projectSecurityModel: securityModel,
        issueFindingsSarif: issue.findings.map(({ evidence }) => evidence.sarif),
      });
      ensurePromptFits(TRIAGE_SYSTEM_PROMPT, triageUserPrompt(request), this.options.maxPromptBytes);
      const output = parseAnalysisOutput(
        triageOutputSchema,
        await this.options.triageAnalyzer.analyze(request, checkout, signal),
      );
      outputs.set(issue.fingerprint, output);
      drafts.push({
        fingerprint: issue.fingerprint,
        findingSarifHashes: issue.findings.map(({ evidence }) => evidence.sarifHash),
        output,
      });
    }
    return { drafts, outputs };
  }

  private async buildRemediationDrafts(
    classification: ScanClassification,
    generatedTriage: ReadonlyMap<string, TriageOutput>,
    checkout: SourceCheckout,
    signal: AbortSignal,
  ): Promise<FindingRemediationDraft[]> {
    const drafts: FindingRemediationDraft[] = [];
    for (const issue of classification.issues) {
      const output = triageOutputFor(issue, generatedTriage);
      if (output.reachability.verdict !== "TP") continue;
      const validatedTriageResult: TPTriageOutput = tpTriageOutputSchema.parse(output);
      for (const finding of issue.findings) {
        if (finding.findingId !== null) continue;
        const request = parseAnalysisInput(remediationRequestSchema, {
          findingSarif: finding.evidence.sarif,
          validatedTriageResult,
        });
        ensurePromptFits(REMEDIATION_SYSTEM_PROMPT, remediationUserPrompt(request), this.options.maxPromptBytes);
        const remediation: RemediationOutput = parseAnalysisOutput(
          remediationOutputSchema,
          await this.options.remediationAnalyzer.analyze(request, checkout, signal),
        );
        drafts.push({
          fingerprint: issue.fingerprint,
          sarifHash: finding.evidence.sarifHash,
          output: remediation,
        });
      }
    }
    return drafts;
  }

  private async scavengeTerminalWorkspaces(): Promise<void> {
    const terminalScans = this.options.persistence.listProjects().flatMap(({ id }) =>
      this.options.persistence.listScans(id).filter(({ stage }) => stage === "completed" || stage === "failed"));
    if (terminalScans.length === 0 || !this.started) return;
    const controller = new AbortController();
    this.activeController = controller;
    this.activeAbortCause = undefined;
    const timer = setTimeout(() => {
      this.activeAbortCause ??= "timeout";
      controller.abort();
    }, this.options.jobTimeoutMs);
    timer.unref();
    try {
      for (const scan of terminalScans) {
        if (!this.started || controller.signal.aborted) return;
        try {
          await boundedCleanup(
            () => this.options.repositorySource.cleanupWorkspace(
              { kind: "scan_processing", scanId: scan.id },
              controller.signal,
            ),
            controller.signal,
          );
        } catch {
          if (controller.signal.aborted) return;
        }
      }
    } finally {
      clearTimeout(timer);
      if (this.activeController === controller) {
        this.activeController = undefined;
        this.activeAbortCause = undefined;
      }
    }
  }

  private async recordFailure(projectId: number, scanId: number, reason: ProcessingFailureReason): Promise<void> {
    const current = this.options.persistence.getScan(projectId, scanId);
    if (current === null || current.stage === "completed" || current.stage === "failed") return;
    try {
      this.options.persistence.failScan(scanId, reason);
    } catch (error) {
      if (error instanceof StateRepositoryError && error.code === "invalid_state") {
        const latest = this.options.persistence.getScan(projectId, scanId);
        if (latest === null || latest.stage === "completed" || latest.stage === "failed") return;
      }
      throw new ScanWorkerError();
    }
  }
}
