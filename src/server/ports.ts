import type {
  NormalizedFindingEvidence,
  Project,
  ProjectSecurityModel,
  Scan,
  SourceContext,
  SourceExcerpt,
} from "../shared/domain.js";
import type {
  RemediationOutput,
  RemediationRequest,
  SecurityModelRequest,
  TriageOutput,
  TriageRequest,
} from "../shared/provider-contracts.js";
import type { ProjectResource, ScanResource } from "../shared/api-contracts.js";
import type {
  ProjectTransition,
  ProcessingFailureReason,
  PublishScanBundle,
  ScanClassification,
  ScanTransition,
  VisibleFindingSourceData,
  VisibleIssueData,
  VisibleIssues,
} from "./store/contracts.js";

export interface ClockPort {
  now(): Date;
}

export interface ProcessRequest {
  executable: string;
  args: readonly string[];
  cwd: string;
  stdin?: string;
  environment: Readonly<Record<string, string>>;
  timeoutMs: number;
  maxInputBytes: number;
  maxOutputBytes: number;
  signal?: AbortSignal;
}

export interface ProcessResult {
  exitCode: number;
  stdout: string;
  stderr: string;
}

export interface ProcessRunnerPort {
  run(request: ProcessRequest): Promise<ProcessResult>;
}

export interface SourceCheckout {
  rootPath: string;
  commitSha: string;
  /** Application-owned exact-tree metadata; remediation requires this manifest. */
  remediationFiles?: readonly SourceCheckoutFile[];
  cleanup(signal?: AbortSignal): Promise<void>;
}

export interface SourceCheckoutFile {
  path: string;
  mode: "100644" | "100755";
  size: number;
  sha256: string;
  text: boolean;
}

export interface RemediationWorkspaceChanges {
  proposedDiff: string;
}

export interface RemediationWorkspace {
  rootPath: string;
  capture(signal?: AbortSignal): Promise<RemediationWorkspaceChanges | null>;
  cleanup(signal?: AbortSignal): Promise<void>;
}

export interface RemediationWorkspaceFactoryPort {
  create(checkout: SourceCheckout, signal?: AbortSignal): Promise<RemediationWorkspace>;
}

export type SourceWorkspaceOwner =
  | { kind: "project"; projectId: number }
  | { kind: "scan_processing"; scanId: number }
  | { kind: "scan_source"; scanId: number };

export interface RepositorySourcePort {
  resolveDefaultCommit(repositoryUrl: string, workspace: SourceWorkspaceOwner, signal?: AbortSignal): Promise<string>;
  materializeCommit(repositoryUrl: string, commitSha: string, workspace: SourceWorkspaceOwner, signal?: AbortSignal): Promise<SourceCheckout>;
  cleanupWorkspace(workspace: SourceWorkspaceOwner, signal?: AbortSignal): Promise<void>;
  buildRepositorySource(checkout: SourceCheckout, signal?: AbortSignal): Promise<string>;
  buildFindingSourceContext(checkout: SourceCheckout, finding: NormalizedFindingEvidence, signal?: AbortSignal): Promise<SourceContext>;
  loadFindingSourceExcerpts(checkout: SourceCheckout, finding: NormalizedFindingEvidence, signal?: AbortSignal): Promise<readonly SourceExcerpt[]>;
}

export interface ScannerPort {
  scan(checkout: SourceCheckout, signal?: AbortSignal): Promise<readonly NormalizedFindingEvidence[]>;
}

export interface SecurityModelAnalyzerPort {
  analyze(request: SecurityModelRequest, signal?: AbortSignal): Promise<ProjectSecurityModel>;
}

export interface TriageAnalyzerPort {
  analyze(request: TriageRequest, checkout: SourceCheckout, signal?: AbortSignal): Promise<TriageOutput>;
}

export interface RemediationAnalyzerPort {
  analyze(request: RemediationRequest, checkout: SourceCheckout, signal?: AbortSignal): Promise<RemediationOutput>;
}

export interface CreateProjectInput {
  name: string;
  repositoryUrl: string;
  createdAt: string;
}

export interface CreateScanInput {
  projectId: number;
  createdAt: string;
}

/** SQLite owns AUTOINCREMENT identity generation; callers never propose IDs. */
export interface PersistencePort {
  open(): Promise<void>;
  close(): Promise<void>;
  createProject(input: CreateProjectInput): Promise<Project>;
  retryProjectOnboarding(projectId: number): Project;
  createScan(input: CreateScanInput): Promise<Scan>;
  getProject(projectId: number): Project | null;
  listProjects(): Project[];
  getScan(projectId: number, scanId: number): Scan | null;
  listScans(projectId: number): Scan[];
  advanceProject(projectId: number, transition: ProjectTransition): Project;
  failProject(projectId: number, reason: ProcessingFailureReason): Project;
  advanceScan(scanId: number, transition: ScanTransition): Scan;
  failScan(scanId: number, reason: ProcessingFailureReason): Scan;
  listRecoverableProjects(): Project[];
  listRecoverableScans(): Scan[];
  classifyScan(projectId: number, scanId: number, evidence: readonly NormalizedFindingEvidence[]): ScanClassification;
  publishScan(bundle: PublishScanBundle): Scan;
  getProjectResource(projectId: number): ProjectResource | null;
  listProjectResources(): ProjectResource[];
  getScanResource(projectId: number, scanId: number): ScanResource | null;
  listScanResources(projectId: number): ScanResource[];
  listVisibleIssues(projectId: number, scanId: number): VisibleIssues;
  getVisibleIssue(projectId: number, scanId: number, issueId: number): VisibleIssueData | null;
  getVisibleFindingSourceData(projectId: number, scanId: number, issueId: number, findingId: number): VisibleFindingSourceData | null;
}
