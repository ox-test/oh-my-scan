import { z } from "zod";
import {
  MAX_ARRAY_ITEMS,
  entityIdSchema,
  issueMetadataSchema,
  normalizedFindingEvidenceStructuralSchema,
  sourceLocationSchema,
  traceStepSchema,
  type NormalizedFindingEvidence,
  type ProjectSecurityModel,
} from "../../shared/domain.js";
import {
  issuesResponseSchema,
  selectedFindingSchema,
  type IssueDetailResponse,
  type IssueSummary,
} from "../../shared/api-contracts.js";
import {
  remediationOutputSchema,
  remediationResultSchema,
  triageOutputSchema,
  triageResultSchema,
} from "../../shared/provider-contracts.js";

export const evidenceProjectionSchema = z.object({
  primaryLocation: sourceLocationSchema,
  trace: z.array(traceStepSchema).max(MAX_ARRAY_ITEMS).optional(),
}).strict();

export const MAX_SCAN_FINDINGS = 100_000;

export type EvidenceProjection = z.infer<typeof evidenceProjectionSchema>;

export interface PersistedEvidenceProjector {
  project(sarif: Record<string, unknown>): EvidenceProjection;
}

export const classifiedFindingSchema = z.object({
  evidence: normalizedFindingEvidenceStructuralSchema,
  findingId: entityIdSchema.nullable(),
  remediation: remediationResultSchema.nullable(),
}).strict();

export const classifiedIssueSchema = z.object({
  fingerprint: z.string().trim().min(1).max(1_024),
  metadata: issueMetadataSchema,
  issueId: entityIdSchema.nullable(),
  triage: triageResultSchema.nullable(),
  findings: z.array(classifiedFindingSchema).min(1).max(MAX_SCAN_FINDINGS),
}).strict().superRefine((value, context) => {
  if ((value.issueId === null) !== (value.triage === null)) {
    context.addIssue({ code: "custom", path: ["triage"], message: "Published issues require canonical triage" });
  }
  for (const [index, finding] of value.findings.entries()) {
    if (finding.findingId === null && finding.remediation !== null) {
      context.addIssue({ code: "custom", path: ["findings", index, "remediation"], message: "New findings cannot have persisted remediation" });
    }
  }
});

export const scanClassificationSchema = z.object({
  projectId: entityIdSchema,
  scanId: entityIdSchema,
  snapshot: z.string().regex(/^[0-9a-f]{64}$/u),
  issues: z.array(classifiedIssueSchema).max(MAX_SCAN_FINDINGS),
}).strict();

export const issueTriageDraftSchema = z.object({
  fingerprint: z.string().trim().min(1).max(1_024),
  findingSarifHashes: z.array(z.string().regex(/^[0-9a-f]{64}$/u)).min(1).max(MAX_SCAN_FINDINGS),
  output: triageOutputSchema,
}).strict();

export const findingRemediationDraftSchema = z.object({
  fingerprint: z.string().trim().min(1).max(1_024),
  sarifHash: z.string().regex(/^[0-9a-f]{64}$/u),
  output: remediationOutputSchema,
}).strict();

export const publishScanBundleSchema = z.object({
  classification: scanClassificationSchema,
  triage: z.array(issueTriageDraftSchema).max(MAX_SCAN_FINDINGS),
  remediation: z.array(findingRemediationDraftSchema).max(MAX_SCAN_FINDINGS),
  createdAt: z.string().datetime({ offset: true }),
}).strict();

export type ClassifiedFinding = z.infer<typeof classifiedFindingSchema>;
export type ClassifiedIssue = z.infer<typeof classifiedIssueSchema>;
export type ScanClassification = z.infer<typeof scanClassificationSchema>;
export type IssueTriageDraft = z.input<typeof issueTriageDraftSchema>;
export type FindingRemediationDraft = z.input<typeof findingRemediationDraftSchema>;
export type PublishScanBundle = z.input<typeof publishScanBundleSchema>;

export const processingFailureReasonSchema = z.enum([
  "repository_access_failed",
  "tool_unavailable",
  "timed_out",
  "invalid_output",
  "interrupted",
  "internal_error",
]);

export type ProcessingFailureReason = z.infer<typeof processingFailureReasonSchema>;

export type PublicationStep =
  | "issue"
  | "finding"
  | "registration"
  | "triage"
  | "remediation"
  | "complete";

export interface PublicationObserver {
  after(step: PublicationStep): void;
}

export type ProjectTransition =
  | { expectedStage: "queued"; nextStage: "downloading" }
  | { expectedStage: "downloading"; nextStage: "identifying_security_model" }
  | { expectedStage: "identifying_security_model"; nextStage: "saving"; securityModel: ProjectSecurityModel }
  | { expectedStage: "saving"; nextStage: "completed" };

export type ScanTransition =
  | { expectedStage: "queued"; nextStage: "downloading" }
  | { expectedStage: "downloading"; nextStage: "scanning"; commitSha: string }
  | { expectedStage: "scanning"; nextStage: "uploading_findings" }
  | { expectedStage: "uploading_findings"; nextStage: "importing_project_data" }
  | { expectedStage: "importing_project_data"; nextStage: "triaging" }
  | { expectedStage: "triaging"; nextStage: "saving_triage_results" }
  | { expectedStage: "saving_triage_results"; nextStage: "remediating" }
  | { expectedStage: "remediating"; nextStage: "saving" };

export interface VisibleIssueData {
  projectId: number;
  scanId: number;
  commitSha: string;
  issue: IssueSummary;
  triage: IssueDetailResponse["triage"];
  findings: Array<z.infer<typeof selectedFindingSchema>>;
}

export interface VisibleFindingSourceData {
  repositoryUrl: string;
  commitSha: string;
  evidence: NormalizedFindingEvidence;
}

export type VisibleIssues = z.infer<typeof issuesResponseSchema>;
