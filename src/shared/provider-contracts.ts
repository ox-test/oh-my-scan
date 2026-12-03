import { z } from "zod";
import {
  MAX_ARRAY_ITEMS,
  MAX_LONG_TEXT,
  MAX_SHORT_TEXT,
  canonicalSarifSchema,
  confidenceSchema,
  entityIdSchema,
  evidenceLocationSchema,
  projectSecurityModelSchema,
  severityLevelSchema,
} from "./domain.js";

const boundedText = (maximum = MAX_SHORT_TEXT) => z.string().trim().min(1).max(maximum);

const reachabilityBase = {
  confidence: confidenceSchema,
  rationale: boundedText(MAX_LONG_TEXT),
  evidence: z.array(evidenceLocationSchema).max(MAX_ARRAY_ITEMS),
  relevantCodeLocations: z.array(evidenceLocationSchema).max(MAX_ARRAY_ITEMS),
  prerequisites: z.array(boundedText(MAX_LONG_TEXT)).max(MAX_ARRAY_ITEMS),
};

const decidedReachabilityBase = {
  ...reachabilityBase,
  evidence: z.array(evidenceLocationSchema).min(1).max(MAX_ARRAY_ITEMS),
};

export const tpReachabilitySchema = z.object({
  verdict: z.literal("TP"),
  ...decidedReachabilityBase,
  uncertaintyOrMissingContext: z.never().optional(),
}).strict();

export const fpReachabilitySchema = z.object({
  verdict: z.literal("FP"),
  ...decidedReachabilityBase,
  uncertaintyOrMissingContext: z.never().optional(),
}).strict();

export const uncertainReachabilitySchema = z.object({
  verdict: z.literal("Uncertain"),
  ...reachabilityBase,
  uncertaintyOrMissingContext: boundedText(MAX_LONG_TEXT),
}).strict();

export const severityAssessmentSchema = z.object({
  level: severityLevelSchema,
  confidence: confidenceSchema,
  rationale: boundedText(MAX_LONG_TEXT),
  impact: boundedText(MAX_LONG_TEXT),
  impactTags: z.array(boundedText()).min(1).max(MAX_ARRAY_ITEMS),
}).strict();

export const tpTriageOutputSchema = z.object({
  reachability: tpReachabilitySchema,
  severity: severityAssessmentSchema,
}).strict();

export const fpTriageOutputSchema = z.object({
  reachability: fpReachabilitySchema,
  severity: z.null(),
}).strict();

export const uncertainTriageOutputSchema = z.object({
  reachability: uncertainReachabilitySchema,
  severity: severityAssessmentSchema,
}).strict();

export const triageOutputSchema = z.union([
  tpTriageOutputSchema,
  fpTriageOutputSchema,
  uncertainTriageOutputSchema,
]);

const remediationBase = {
  remediationConfidence: confidenceSchema,
  remediationExplanation: boundedText(MAX_LONG_TEXT),
  limitations: z.array(boundedText(MAX_LONG_TEXT)).max(MAX_ARRAY_ITEMS),
};

const remediationMetadataFields = {
  whatChanged: boundedText(MAX_LONG_TEXT),
  howThisAddressesIssue: boundedText(MAX_LONG_TEXT),
  validationRecommendations: z.array(boundedText(MAX_LONG_TEXT)).min(1).max(MAX_ARRAY_ITEMS),
};

export const generatedRemediationModelOutputSchema = z.object({
  outcome: z.literal("generated"),
  ...remediationBase,
  ...remediationMetadataFields,
  uncertaintyOrMissingContext: z.never().optional(),
  whyNotGenerated: z.never().optional(),
}).strict();

export const uncertainRemediationModelOutputSchema = z.object({
  outcome: z.literal("uncertain"),
  ...remediationBase,
  ...remediationMetadataFields,
  uncertaintyOrMissingContext: boundedText(MAX_LONG_TEXT),
  whyNotGenerated: z.never().optional(),
}).strict();

export const manualRequiredRemediationModelOutputSchema = z.object({
  outcome: z.literal("manual_required"),
  ...remediationBase,
  whatChanged: z.never().optional(),
  howThisAddressesIssue: z.never().optional(),
  validationRecommendations: z.never().optional(),
  uncertaintyOrMissingContext: z.never().optional(),
  whyNotGenerated: boundedText(MAX_LONG_TEXT),
}).strict();

export const remediationModelOutputSchema = z.discriminatedUnion("outcome", [
  generatedRemediationModelOutputSchema,
  uncertainRemediationModelOutputSchema,
  manualRequiredRemediationModelOutputSchema,
]);

const patchFields = {
  proposedDiff: boundedText(250_000),
  ...remediationMetadataFields,
};

export const generatedRemediationOutputSchema = z.object({
  outcome: z.literal("generated"),
  ...remediationBase,
  ...patchFields,
  uncertaintyOrMissingContext: z.never().optional(),
  whyNotGenerated: z.never().optional(),
}).strict();

export const uncertainRemediationOutputSchema = z.object({
  outcome: z.literal("uncertain"),
  ...remediationBase,
  ...patchFields,
  uncertaintyOrMissingContext: boundedText(MAX_LONG_TEXT),
  whyNotGenerated: z.never().optional(),
}).strict();

export const manualRequiredRemediationOutputSchema = z.object({
  outcome: z.literal("manual_required"),
  ...remediationBase,
  proposedDiff: z.never().optional(),
  whatChanged: z.never().optional(),
  howThisAddressesIssue: z.never().optional(),
  validationRecommendations: z.never().optional(),
  uncertaintyOrMissingContext: z.never().optional(),
  whyNotGenerated: boundedText(MAX_LONG_TEXT),
}).strict();

export const remediationOutputSchema = z.discriminatedUnion("outcome", [
  generatedRemediationOutputSchema,
  uncertainRemediationOutputSchema,
  manualRequiredRemediationOutputSchema,
]);

export const securityModelRequestSchema = z.object({
  repositorySource: boundedText(2_000_000),
}).strict();

export const triageRequestSchema = z.object({
  projectSecurityModel: projectSecurityModelSchema,
  issueFindingsSarif: z.array(canonicalSarifSchema).min(1).max(MAX_ARRAY_ITEMS),
}).strict();

export const remediationRequestSchema = z.object({
  findingSarif: canonicalSarifSchema,
  validatedTriageResult: tpTriageOutputSchema,
}).strict();

const indexedSeverityAgreement = <T extends z.infer<typeof tpTriageOutputSchema> | z.infer<typeof uncertainTriageOutputSchema>>(
  value: { severity: string; impactTags: string[]; result: T },
  context: z.RefinementCtx,
) => {
  if (value.severity !== value.result.severity.level) {
    context.addIssue({ code: "custom", path: ["severity"], message: "Indexed severity must match the provider result" });
  }
  if (JSON.stringify(value.impactTags) !== JSON.stringify(value.result.severity.impactTags)) {
    context.addIssue({ code: "custom", path: ["impactTags"], message: "Indexed impact tags must match the provider result" });
  }
};

const tpTriageResultSchema = z.object({
  issueId: entityIdSchema,
  verdict: z.literal("TP"),
  severity: severityLevelSchema,
  impactTags: z.array(boundedText()).min(1).max(MAX_ARRAY_ITEMS),
  result: tpTriageOutputSchema,
}).strict().superRefine(indexedSeverityAgreement);

const uncertainTriageResultSchema = z.object({
  issueId: entityIdSchema,
  verdict: z.literal("Uncertain"),
  severity: severityLevelSchema,
  impactTags: z.array(boundedText()).min(1).max(MAX_ARRAY_ITEMS),
  result: uncertainTriageOutputSchema,
}).strict().superRefine(indexedSeverityAgreement);

const fpTriageResultSchema = z.object({
  issueId: entityIdSchema,
  verdict: z.literal("FP"),
  severity: z.null(),
  impactTags: z.null(),
  result: fpTriageOutputSchema,
}).strict();

export const triageResultSchema = z.union([
  tpTriageResultSchema,
  fpTriageResultSchema,
  uncertainTriageResultSchema,
]);

export const remediationResultSchema = z.discriminatedUnion("outcome", [
  z.object({ findingId: entityIdSchema, outcome: z.literal("generated"), result: generatedRemediationOutputSchema }).strict(),
  z.object({ findingId: entityIdSchema, outcome: z.literal("uncertain"), result: uncertainRemediationOutputSchema }).strict(),
  z.object({ findingId: entityIdSchema, outcome: z.literal("manual_required"), result: manualRequiredRemediationOutputSchema }).strict(),
]);

export type TriageOutput = z.infer<typeof triageOutputSchema>;
export type TPTriageOutput = z.infer<typeof tpTriageOutputSchema>;
export type RemediationModelOutput = z.infer<typeof remediationModelOutputSchema>;
export type RemediationOutput = z.infer<typeof remediationOutputSchema>;
export type TriageResult = z.infer<typeof triageResultSchema>;
export type RemediationResult = z.infer<typeof remediationResultSchema>;
export type SecurityModelRequest = z.infer<typeof securityModelRequestSchema>;
export type TriageRequest = z.infer<typeof triageRequestSchema>;
export type RemediationRequest = z.infer<typeof remediationRequestSchema>;
