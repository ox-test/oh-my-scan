import { z } from "zod";
import {
  repositoryPathSchema,
  type Project,
  type ProjectSecurityModel,
} from "../../shared/domain.js";
import { securityModelRequestSchema } from "../../shared/provider-contracts.js";
import { CodexAnalysisError } from "../adapters/codex/errors.js";
import { RepositorySourceError } from "../adapters/git/errors.js";
import type {
  PersistencePort,
  RepositorySourcePort,
  SecurityModelAnalyzerPort,
  SourceCheckout,
  SourceWorkspaceOwner,
} from "../ports.js";
import { ProcessRunError } from "../process/errors.js";
import type { ProcessingFailureReason } from "../store/contracts.js";
import { StateRepositoryError } from "../store/errors.js";
import type { ProjectOnboardingQueuePort } from "../projects/project-service.js";
import { OnboardingWorkerError } from "./errors.js";

const MAX_SOURCE_FILES = 100_000;

const repositorySourceSchema = z.object({
  files: z.array(z.object({
    path: repositoryPathSchema,
    content: z.string(),
    truncated: z.literal(false),
  }).strict()).max(MAX_SOURCE_FILES),
}).strict();

export type ProjectOnboardingPersistence = Pick<
  PersistencePort,
  "getProject" | "listProjects" | "listRecoverableProjects" | "advanceProject" | "failProject"
>;

export interface ProjectOnboardingWorkerOptions {
  persistence: ProjectOnboardingPersistence;
  repositorySource: RepositorySourcePort;
  securityModelAnalyzer: SecurityModelAnalyzerPort;
  jobTimeoutMs: number;
  maxRepositorySourceBytes: number;
  maxRepositoryFiles: number;
}

type AbortCause = "stop" | "timeout";

function positiveSafeInteger(value: number): boolean {
  return Number.isSafeInteger(value) && value > 0;
}

function validateRepositorySource(
  source: string,
  maximumBytes: number,
  maximumFiles: number,
): string {
  if (typeof source !== "string" || Buffer.byteLength(source, "utf8") > maximumBytes) {
    throw new RepositorySourceError("source_limit");
  }
  let raw: unknown;
  try {
    raw = JSON.parse(source);
  } catch {
    throw new RepositorySourceError("invalid_source");
  }
  const parsed = repositorySourceSchema.safeParse(raw);
  if (
    !parsed.success
    || parsed.data.files.length > maximumFiles
    || JSON.stringify(parsed.data) !== source
  ) {
    throw new RepositorySourceError("invalid_source");
  }
  let previous: string | undefined;
  for (const file of parsed.data.files) {
    if (previous !== undefined && file.path <= previous) {
      throw new RepositorySourceError("invalid_source");
    }
    previous = file.path;
  }
  return securityModelRequestSchema.parse({ repositorySource: source }).repositorySource;
}

function failureReason(error: unknown, abortCause: AbortCause | undefined): ProcessingFailureReason {
  if (abortCause === "timeout" || (error instanceof ProcessRunError && error.code === "timed_out")) {
    return "timed_out";
  }
  if (abortCause === "stop") return "interrupted";
  if (error instanceof RepositorySourceError) {
    return error.code === "aborted" ? "interrupted" : "repository_access_failed";
  }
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
  if (error instanceof z.ZodError) return "invalid_output";
  return "internal_error";
}

async function boundedCleanup(
  cleanup: () => Promise<void>,
  signal: AbortSignal,
): Promise<void> {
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

export class ProjectOnboardingWorker implements ProjectOnboardingQueuePort {
  private started = false;
  private wakeRequested = false;
  private loopPromise: Promise<void> | undefined;
  private activeController: AbortController | undefined;
  private activeAbortCause: AbortCause | undefined;
  private loopFailure: OnboardingWorkerError | undefined;
  private scavengeRequired = true;
  private readiness: Promise<void> | undefined;
  private resolveReadiness: (() => void) | undefined;
  private rejectReadiness: ((error: OnboardingWorkerError) => void) | undefined;
  private forceStopped = false;

  constructor(private readonly options: ProjectOnboardingWorkerOptions) {
    if (
      !positiveSafeInteger(options.jobTimeoutMs)
      || !positiveSafeInteger(options.maxRepositorySourceBytes)
      || !positiveSafeInteger(options.maxRepositoryFiles)
      || options.maxRepositoryFiles > MAX_SOURCE_FILES
    ) {
      throw new OnboardingWorkerError();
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
    if (!this.started || this.readiness === undefined) return Promise.reject(new OnboardingWorkerError());
    return this.readiness;
  }

  notify(): void {
    this.wakeRequested = true;
    this.schedule();
  }

  async drain(): Promise<void> {
    if (!this.started) throw new OnboardingWorkerError();
    this.notify();
    while (true) {
      const active = this.loopPromise;
      if (active !== undefined) await active;
      if (this.loopFailure !== undefined) throw this.loopFailure;
      if (!this.started) return;
      let recoverable: Project[];
      try {
        recoverable = this.options.persistence.listRecoverableProjects();
      } catch {
        throw new OnboardingWorkerError();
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
    if (this.resolveReadiness !== undefined) this.rejectReady(new OnboardingWorkerError());
  }

  /** Deadline fallback: synchronously prevents every future persistence write. */
  forceStop(): void {
    this.started = false;
    this.wakeRequested = false;
    this.forceStopped = true;
    this.rejectReady(new OnboardingWorkerError());
    if (this.activeController !== undefined) {
      this.activeAbortCause ??= "stop";
      this.activeController.abort();
    }
  }

  private schedule(): void {
    if (!this.started || this.loopPromise !== undefined) return;
    const run = this.runLoop().catch(() => {
      const failure = new OnboardingWorkerError();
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
      const projects = this.options.persistence.listRecoverableProjects();
      this.markReady();
      if (projects.length === 0) return;
      for (const project of projects) {
        if (!this.started) return;
        await this.processProject(project.id);
      }
    }
  }

  private markReady(): void {
    this.resolveReadiness?.();
    this.resolveReadiness = undefined;
    this.rejectReadiness = undefined;
  }

  private rejectReady(error: OnboardingWorkerError): void {
    this.rejectReadiness?.(error);
    this.resolveReadiness = undefined;
    this.rejectReadiness = undefined;
  }

  private async processProject(projectId: number): Promise<void> {
    const controller = new AbortController();
    this.activeController = controller;
    this.activeAbortCause = undefined;
    const timer = setTimeout(() => {
      this.activeAbortCause ??= "timeout";
      controller.abort();
    }, this.options.jobTimeoutMs);
    timer.unref();
    const workspace: SourceWorkspaceOwner = { kind: "project", projectId };
    let checkout: SourceCheckout | undefined;
    let primaryFailure: unknown;
    try {
      // This worker is the exclusive onboarding owner for this project. Clear
      // every strictly validated generation once, before creating new work.
      // Ordinary source consumers never invoke this broad owner scavenger.
      await boundedCleanup(
        () => this.options.repositorySource.cleanupWorkspace(workspace, controller.signal),
        controller.signal,
      );
      if (this.forceStopped) return;
      let project = this.options.persistence.getProject(projectId);
      if (project === null || project.stage === "completed" || project.stage === "failed") {
        throw new Error("project queue item is unavailable");
      }

      if (project.stage === "queued") {
        project = this.options.persistence.advanceProject(projectId, {
          expectedStage: "queued",
          nextStage: "downloading",
        });
      }

      if (project.stage === "downloading" || project.stage === "identifying_security_model") {
        const commitSha = await this.options.repositorySource.resolveDefaultCommit(
          project.repositoryUrl,
          workspace,
          controller.signal,
        );
        if (this.forceStopped) return;
        checkout = await this.options.repositorySource.materializeCommit(
          project.repositoryUrl,
          commitSha,
          workspace,
          controller.signal,
        );
        if (this.forceStopped) return;
        const source = validateRepositorySource(
          await this.options.repositorySource.buildRepositorySource(checkout, controller.signal),
          this.options.maxRepositorySourceBytes,
          this.options.maxRepositoryFiles,
        );
        if (this.forceStopped) return;
        if (project.stage === "downloading") {
          project = this.options.persistence.advanceProject(projectId, {
            expectedStage: "downloading",
            nextStage: "identifying_security_model",
          });
        }
        const securityModel: ProjectSecurityModel = await this.options.securityModelAnalyzer.analyze(
          { repositorySource: source },
          controller.signal,
        );
        if (this.forceStopped) return;
        project = this.options.persistence.advanceProject(projectId, {
          expectedStage: "identifying_security_model",
          nextStage: "saving",
          securityModel,
        });
      }

      if (project.stage !== "saving") throw new Error("invalid project recovery stage");
    } catch (error) {
      primaryFailure = error;
    }

    const primaryReason = primaryFailure === undefined
      ? undefined
      : failureReason(primaryFailure, this.activeAbortCause);
    let cleanupFailure: unknown;
    if (checkout !== undefined) {
      try {
        await boundedCleanup(
          () => checkout.cleanup(controller.signal),
          controller.signal,
        );
      } catch (error) {
        cleanupFailure = error;
      }
    }

    try {
      if (this.forceStopped) return;
      if (primaryFailure instanceof StateRepositoryError && primaryFailure.code === "invalid_state") {
        this.wakeRequested = true;
      } else if (primaryReason !== undefined) {
        await this.recordFailure(projectId, primaryReason);
      } else if (cleanupFailure !== undefined || controller.signal.aborted) {
        await this.recordFailure(
          projectId,
          failureReason(cleanupFailure ?? new RepositorySourceError("aborted"), this.activeAbortCause),
        );
      } else {
        try {
          this.options.persistence.advanceProject(projectId, {
            expectedStage: "saving",
            nextStage: "completed",
          });
        } catch (error) {
          if (error instanceof StateRepositoryError && error.code === "invalid_state") {
            this.wakeRequested = true;
          } else {
            await this.recordFailure(projectId, failureReason(error, this.activeAbortCause));
          }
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

  private async scavengeTerminalWorkspaces(): Promise<void> {
    const projects = this.options.persistence.listProjects()
      .filter(({ stage }) => stage === "completed" || stage === "failed");
    if (projects.length === 0 || !this.started) return;
    const controller = new AbortController();
    this.activeController = controller;
    this.activeAbortCause = undefined;
    const timer = setTimeout(() => {
      this.activeAbortCause ??= "timeout";
      controller.abort();
    }, this.options.jobTimeoutMs);
    timer.unref();
    try {
      for (const project of projects) {
        if (!this.started || controller.signal.aborted) return;
        try {
          await boundedCleanup(
            () => this.options.repositorySource.cleanupWorkspace(
              { kind: "project", projectId: project.id },
              controller.signal,
            ),
            controller.signal,
          );
        } catch {
          if (controller.signal.aborted) return;
          // The exact owner is retried on the next worker start. Other owner
          // workspaces remain isolated and can still be processed safely.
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

  private async recordFailure(projectId: number, reason: ProcessingFailureReason): Promise<void> {
    const current = this.options.persistence.getProject(projectId);
    if (current === null || current.stage === "completed" || current.stage === "failed") return;
    try {
      this.options.persistence.failProject(projectId, reason);
    } catch (error) {
      if (error instanceof StateRepositoryError && error.code === "invalid_state") {
        const latest = this.options.persistence.getProject(projectId);
        if (latest?.stage === "completed" || latest?.stage === "failed") return;
      }
      throw new OnboardingWorkerError();
    }
  }
}
