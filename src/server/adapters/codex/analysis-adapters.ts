import {
  type ProjectSecurityModel,
} from "../../../shared/domain.js";
import {
  remediationRequestSchema,
  remediationOutputSchema,
  securityModelRequestSchema,
  triageRequestSchema,
  type RemediationOutput,
  type RemediationRequest,
  type SecurityModelRequest,
  type TriageOutput,
  type TriageRequest,
} from "../../../shared/provider-contracts.js";
import type {
  RemediationAnalyzerPort,
  RemediationWorkspaceFactoryPort,
  SecurityModelAnalyzerPort,
  SourceCheckout,
  TriageAnalyzerPort,
} from "../../ports.js";
import { CodexAnalysisError, CodexCleanupError } from "./errors.js";
import {
  REMEDIATION_SYSTEM_PROMPT,
  SECURITY_MODEL_SYSTEM_PROMPT,
  TRIAGE_SYSTEM_PROMPT,
  remediationUserPrompt,
  securityModelUserPrompt,
  triageUserPrompt,
} from "./prompts.js";
import { CodexJsonRunner } from "./codex-json-runner.js";
import type {
  RemediationModelRunnerPort,
  TriageWorkspaceModelRunnerPort,
} from "./codex-remediation-runner.js";
import { validateTriageSemantics } from "./semantic-validation.js";
import {
  securityModelTransportContract,
} from "./transport-schemas.js";

function parseRequest<T>(parse: () => T): T {
  try {
    return parse();
  } catch {
    throw new CodexAnalysisError("invalid_request");
  }
}

function containsPrivatePath(value: string, paths: readonly string[]): boolean {
  return paths.some((path) => path.length > 0 && [
    path,
    path.replaceAll("\\", "/"),
    path.replaceAll("/", "\\"),
    path.replaceAll("/", "\\/"),
    path.replaceAll("\\", "\\\\"),
  ].some((variant) => value.includes(variant)));
}

export class CodexSecurityModelAdapter implements SecurityModelAnalyzerPort {
  constructor(private readonly runner: CodexJsonRunner) {}

  async analyze(request: SecurityModelRequest, signal?: AbortSignal): Promise<ProjectSecurityModel> {
    const parsed = parseRequest(() => securityModelRequestSchema.parse(request));
    return this.runner.run(
      SECURITY_MODEL_SYSTEM_PROMPT,
      securityModelUserPrompt(parsed),
      securityModelTransportContract,
      (output) => output,
      signal,
    );
  }
}

export class CodexTriageAdapter implements TriageAnalyzerPort {
  constructor(private readonly runner: TriageWorkspaceModelRunnerPort) {}

  async analyze(
    request: TriageRequest,
    checkout: SourceCheckout,
    signal?: AbortSignal,
  ): Promise<TriageOutput> {
    const parsed = parseRequest(() => triageRequestSchema.parse(request));
    return this.runner.runTriage(
      TRIAGE_SYSTEM_PROMPT,
      triageUserPrompt(parsed),
      checkout.rootPath,
      (output) => validateTriageSemantics(output, parsed.projectSecurityModel),
      signal,
    );
  }
}

export class CodexRemediationAdapter implements RemediationAnalyzerPort {
  constructor(
    private readonly runner: RemediationModelRunnerPort,
    private readonly workspaceFactory: RemediationWorkspaceFactoryPort,
  ) {}

  async analyze(
    request: RemediationRequest,
    checkout: SourceCheckout,
    signal?: AbortSignal,
  ): Promise<RemediationOutput> {
    const parsed = parseRequest(() => remediationRequestSchema.parse(request));
    const userPrompt = remediationUserPrompt(parsed);
    let protocolFailures = 0;
    for (const effort of ["medium", "low"] as const) {
      let workspace: Awaited<ReturnType<RemediationWorkspaceFactoryPort["create"]>> | undefined;
      let output: RemediationOutput | undefined;
      let failure: unknown;
      try {
        workspace = await this.workspaceFactory.create(checkout, signal);
        const attempt = await this.runner.runAttempt(
          REMEDIATION_SYSTEM_PROMPT,
          userPrompt,
          effort,
          workspace.rootPath,
          signal,
        );
        const changes = await workspace.capture(signal);
        if (changes !== null && containsPrivatePath(changes.proposedDiff, attempt.forbiddenPaths)) {
          throw new CodexAnalysisError("analysis_failed");
        }
        if (attempt.output.outcome === "manual_required") {
          if (changes !== null) throw new CodexAnalysisError("analysis_failed");
          output = remediationOutputSchema.parse(attempt.output);
        } else {
          if (changes === null) throw new CodexAnalysisError("analysis_failed");
          output = remediationOutputSchema.parse({ ...attempt.output, ...changes });
        }
      } catch (error) {
        failure = error;
      }
      if (workspace !== undefined) {
        try {
          await workspace.cleanup();
        } catch (error) {
          if (error instanceof CodexAnalysisError) throw error;
          throw new CodexCleanupError();
        }
      }
      if (failure === undefined && output !== undefined) return output;
      if (failure instanceof CodexCleanupError) throw failure;
      if (failure instanceof CodexAnalysisError && failure.code === "aborted") throw failure;
      if (failure instanceof CodexAnalysisError && failure.code === "unsupported_protocol") {
        protocolFailures += 1;
      }
    }
    if (protocolFailures === 2) throw new CodexAnalysisError("unsupported_protocol");
    throw new CodexAnalysisError("analysis_failed");
  }
}
