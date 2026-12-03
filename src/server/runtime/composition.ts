import type { AppConfig } from "../config.js";
import { NodeProcessRunner } from "../process/process-runner.js";
import { GitSourceAdapter } from "../adapters/git/git-source-adapter.js";
import { OpenGrepScannerAdapter, defaultOpenGrepRulesDirectory } from "../adapters/opengrep/opengrep-scanner-adapter.js";
import { verifyOpenGrepRuleset } from "../adapters/opengrep/ruleset.js";
import { projectPersistedOpenGrepSarif } from "../adapters/opengrep/sarif.js";
import { CodexJsonRunner } from "../adapters/codex/codex-json-runner.js";
import { CodexRemediationRunner } from "../adapters/codex/codex-remediation-runner.js";
import { GitRemediationWorkspaceFactory } from "../adapters/git/remediation-workspace.js";
import {
  CodexRemediationAdapter,
  CodexSecurityModelAdapter,
  CodexTriageAdapter,
} from "../adapters/codex/analysis-adapters.js";
import { SqliteStateRepository } from "../store/state-repository.js";
import { ProjectOnboardingWorker } from "../workers/project-onboarding-worker.js";
import { ScanWorker } from "../workers/scan-worker.js";
import { ProjectService } from "../projects/project-service.js";
import { ScanService } from "../scans/scan-service.js";
import { IssueService } from "../issues/issue-service.js";
import { FindingSourceService } from "../issues/source-service.js";
import type { RuntimeComponents } from "./runtime.js";

const clock = { now: () => new Date() };

export async function createProductionComponents(config: AppConfig): Promise<RuntimeComponents> {
  // This validates the immutable bundled rules without invoking a live tool.
  // Explicit Git/OpenGrep/Codex executable smokes remain Task 8.3.
  await verifyOpenGrepRuleset(defaultOpenGrepRulesDirectory());

  const processRunner = new NodeProcessRunner();
  const source = new GitSourceAdapter({
    processRunner,
    gitExecutable: config.gitExecutable,
    commandTimeoutMs: config.gitCommandTimeoutMs,
    maxProcessInputBytes: config.maxProcessInputBytes,
    maxProcessOutputBytes: config.maxProcessOutputBytes,
    maxObjectDatabaseBytes: config.maxGitObjectDatabaseBytes,
    maxRepositoryBytes: config.maxRepositoryBytes,
    maxRepositoryFiles: config.maxRepositoryFiles,
    maxSourceContextBytes: config.maxSourceContextBytes,
  });
  const scanner = new OpenGrepScannerAdapter({
    processRunner,
    executable: config.opengrepExecutable,
    commandTimeoutMs: config.opengrepCommandTimeoutMs,
    maxProcessInputBytes: config.maxProcessInputBytes,
    maxProcessOutputBytes: config.maxProcessOutputBytes,
    maxFindings: config.maxFindings,
  });
  const codexRunner = new CodexJsonRunner({
    processRunner,
    executable: config.codexExecutable,
    codexHome: config.codexHome,
    commandTimeoutMs: config.codexCommandTimeoutMs,
    maxProcessInputBytes: config.maxProcessInputBytes,
    maxProcessOutputBytes: config.maxProcessOutputBytes,
    maxPromptBytes: config.maxPromptBytes,
    maxModelOutputBytes: config.maxModelOutputBytes,
  });
  const remediationRunner = new CodexRemediationRunner({
    processRunner,
    executable: config.codexExecutable,
    codexHome: config.codexHome,
    commandTimeoutMs: config.codexCommandTimeoutMs,
    maxProcessInputBytes: config.maxProcessInputBytes,
    maxProcessOutputBytes: config.maxProcessOutputBytes,
    maxPromptBytes: config.maxPromptBytes,
    maxModelOutputBytes: config.maxModelOutputBytes,
  });
  const remediationWorkspaces = new GitRemediationWorkspaceFactory({
    processRunner,
    gitExecutable: config.gitExecutable,
    commandTimeoutMs: config.gitCommandTimeoutMs,
    maxProcessInputBytes: config.maxProcessInputBytes,
    maxProcessOutputBytes: config.maxProcessOutputBytes,
    maxRepositoryBytes: config.maxRepositoryBytes,
    maxRepositoryFiles: config.maxRepositoryFiles,
  });
  const repository = new SqliteStateRepository(config.databasePath, {
    maxFindings: config.maxFindings,
    evidenceProjector: { project: projectPersistedOpenGrepSarif },
  });
  const onboardingWorker = new ProjectOnboardingWorker({
    persistence: repository,
    repositorySource: source,
    securityModelAnalyzer: new CodexSecurityModelAdapter(codexRunner),
    jobTimeoutMs: config.jobTimeoutMs,
    maxRepositorySourceBytes: config.maxSourceContextBytes,
    maxRepositoryFiles: config.maxRepositoryFiles,
  });
  const scanWorker = new ScanWorker({
    persistence: repository,
    repositorySource: source,
    scanner,
    triageAnalyzer: new CodexTriageAdapter(remediationRunner),
    remediationAnalyzer: new CodexRemediationAdapter(remediationRunner, remediationWorkspaces),
    clock,
    jobTimeoutMs: config.jobTimeoutMs,
    maxPromptBytes: config.maxPromptBytes,
  });
  const projects = new ProjectService(repository, onboardingWorker, clock);
  const scans = new ScanService(repository, scanWorker, clock);
  const issues = new IssueService(repository);
  const sources = new FindingSourceService(repository, source);

  return {
    repository,
    onboardingWorker,
    scanWorker,
    api: { projects, scans, issues, sources, jsonBodyLimitBytes: config.jsonBodyLimitBytes },
  };
}
