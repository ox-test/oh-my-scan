import { z } from "zod";
import {
  MAX_ARRAY_ITEMS,
  MAX_LONG_TEXT,
  MAX_SHORT_TEXT,
  MAX_SOURCE_CONTEXT_BYTES,
  canonicalRepositoryUrlSchema,
  commitShaSchema,
  confidenceSchema,
  entityIdSchema,
  issueMetadataSchema,
  publicGitHubUrlInputSchema,
  scanSchema,
  severityLevelSchema,
  sourceExcerptSchema,
  sourceLocationSchema,
  traceStepSchema,
} from "./domain.js";
import {
  generatedRemediationOutputSchema,
  manualRequiredRemediationOutputSchema,
  uncertainRemediationOutputSchema,
} from "./provider-contracts.js";

const boundedText = (maximum = MAX_SHORT_TEXT) => z.string().trim().min(1).max(maximum);
const countSchema = z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER);

export const issueStatusSchema = z.enum(["new", "open"]);
export const visibleIssueCountsSchema = z.object({ newCount: countSchema, openCount: countSchema }).strict();

const publicProjectBaseSchema = z.object({
  id: entityIdSchema,
  name: boundedText(200),
  repositoryUrl: canonicalRepositoryUrlSchema,
  createdAt: z.string().datetime({ offset: true }),
});

export const publicProjectSchema = z.discriminatedUnion("stage", [
  publicProjectBaseSchema.extend({ stage: z.literal("queued"), error: z.null() }).strict(),
  publicProjectBaseSchema.extend({ stage: z.literal("downloading"), error: z.null() }).strict(),
  publicProjectBaseSchema.extend({ stage: z.literal("identifying_security_model"), error: z.null() }).strict(),
  publicProjectBaseSchema.extend({ stage: z.literal("saving"), error: z.null() }).strict(),
  publicProjectBaseSchema.extend({ stage: z.literal("completed"), error: z.null() }).strict(),
  publicProjectBaseSchema.extend({ stage: z.literal("failed"), error: boundedText(MAX_LONG_TEXT) }).strict(),
]);

export const projectResourceSchema = z.object({
  project: publicProjectSchema,
  latestCompletedScanId: entityIdSchema.nullable(),
  counts: visibleIssueCountsSchema,
}).strict().superRefine((value, context) => {
  if (value.latestCompletedScanId === null && (value.counts.newCount !== 0 || value.counts.openCount !== 0)) {
    context.addIssue({ code: "custom", path: ["counts"], message: "A project without a completed scan must have 0/0 counts" });
  }
});

export const projectsResponseSchema = z.object({ items: z.array(projectResourceSchema).max(MAX_ARRAY_ITEMS) }).strict();

export const registerProjectRequestSchema = z.object({
  name: boundedText(200),
  repositoryUrl: publicGitHubUrlInputSchema,
}).strict();

export const retryProjectOnboardingRequestSchema = z.object({}).strict();
export const createScanRequestSchema = z.object({}).strict();
export const emptyQuerySchema = z.object({}).strict();

const routeIdSchema = z.string().regex(/^[1-9]\d{0,15}$/u).transform((value, context) => {
  const parsed = Number(value);
  const result = entityIdSchema.safeParse(parsed);
  if (!result.success) {
    context.addIssue({ code: "custom", message: "Route ID is outside the supported range" });
    return z.NEVER;
  }
  return result.data;
});

export const projectRouteParamsSchema = z.object({ projectId: routeIdSchema }).strict();
export const scanRouteParamsSchema = projectRouteParamsSchema.extend({ scanId: routeIdSchema }).strict();
export const issueRouteParamsSchema = scanRouteParamsSchema.extend({ issueId: routeIdSchema }).strict();
export const findingSourceRouteParamsSchema = issueRouteParamsSchema.extend({ findingId: routeIdSchema }).strict();

export const scanResourceSchema = z.object({
  scan: scanSchema,
  newCount: countSchema.nullable(),
  openCount: countSchema.nullable(),
}).strict().superRefine((value, context) => {
  const completed = value.scan.stage === "completed";
  if (completed && (value.newCount === null || value.openCount === null)) {
    context.addIssue({ code: "custom", path: ["newCount"], message: "Completed scans require numeric counts" });
  }
  if (!completed && (value.newCount !== null || value.openCount !== null)) {
    context.addIssue({ code: "custom", path: ["newCount"], message: "Non-completed scans require null counts" });
  }
});

export const scansResponseSchema = z.object({
  projectId: entityIdSchema,
  items: z.array(scanResourceSchema).max(MAX_ARRAY_ITEMS),
}).strict();

export const issueSummarySchema = z.object({
  id: entityIdSchema,
  ...issueMetadataSchema.shape,
  status: issueStatusSchema,
  severity: severityLevelSchema,
  severityConfidence: confidenceSchema,
  impactTags: z.array(boundedText()).min(1).max(MAX_ARRAY_ITEMS),
  primaryLocation: sourceLocationSchema,
}).strict();

export const issuesResponseSchema = z.object({
  scanStage: z.literal("completed"),
  projectId: entityIdSchema,
  scanId: entityIdSchema,
  counts: visibleIssueCountsSchema,
  availableImpactTags: z.array(boundedText()).max(MAX_ARRAY_ITEMS),
  filteredCount: countSchema,
  items: z.array(issueSummarySchema).max(MAX_ARRAY_ITEMS),
}).strict();

const repeatedQueryValue = <T extends z.ZodType<string>>(schema: T) => z.union([
  schema.transform((value) => [value]),
  z.array(schema).min(1).max(MAX_ARRAY_ITEMS),
]);

export const issueListQuerySchema = z.object({
  status: repeatedQueryValue(issueStatusSchema).optional(),
  severity: repeatedQueryValue(severityLevelSchema).optional(),
  impactTag: repeatedQueryValue(boundedText()).optional(),
}).strict().transform((value, context) => {
  const filters = {
    statuses: value.status ?? [],
    severities: value.severity ?? [],
    impactTags: value.impactTag ?? [],
  };
  for (const [key, items] of Object.entries(filters)) {
    if (new Set(items).size !== items.length) {
      context.addIssue({ code: "custom", path: [key], message: "Filter values must be unique" });
    }
  }
  return filters;
});

export const issueDetailQuerySchema = z.object({
  findingId: routeIdSchema.optional(),
}).strict();

const publicEvidenceSchema = z.object({
  file: sourceLocationSchema.shape.file,
  line: entityIdSchema,
  explanation: boundedText(MAX_LONG_TEXT),
}).strict();

export const publicReachabilitySchema = z.object({
  confidence: confidenceSchema,
  rationale: boundedText(MAX_LONG_TEXT),
  evidence: z.array(publicEvidenceSchema).min(1).max(MAX_ARRAY_ITEMS),
  relevantCodeLocations: z.array(publicEvidenceSchema).max(MAX_ARRAY_ITEMS),
  prerequisites: z.array(boundedText(MAX_LONG_TEXT)).max(MAX_ARRAY_ITEMS),
}).strict();

export const publicSeveritySchema = z.object({
  level: severityLevelSchema,
  confidence: confidenceSchema,
  rationale: boundedText(MAX_LONG_TEXT),
  impact: boundedText(MAX_LONG_TEXT),
  impactTags: z.array(boundedText()).min(1).max(MAX_ARRAY_ITEMS),
}).strict();

export const publicTriageSchema = z.object({
  reachability: publicReachabilitySchema,
  severity: publicSeveritySchema,
}).strict();

export const publicRemediationSchema = z.discriminatedUnion("outcome", [
  generatedRemediationOutputSchema,
  uncertainRemediationOutputSchema,
  manualRequiredRemediationOutputSchema,
]);

export const selectedFindingSchema = z.object({
  id: entityIdSchema,
  sarifHash: z.string().regex(/^[0-9a-f]{64}$/u),
  primaryLocation: sourceLocationSchema,
  trace: z.array(traceStepSchema).max(MAX_ARRAY_ITEMS).optional(),
  remediation: publicRemediationSchema,
}).strict();

export const findingNavigationSchema = z.object({
  position: z.number().int().positive(),
  count: z.number().int().positive(),
  previousFindingId: entityIdSchema.nullable(),
  nextFindingId: entityIdSchema.nullable(),
}).strict().superRefine((value, context) => {
  if (value.position > value.count) {
    context.addIssue({ code: "custom", path: ["position"], message: "Position must not exceed count" });
  }
  if ((value.position === 1) !== (value.previousFindingId === null)) {
    context.addIssue({ code: "custom", path: ["previousFindingId"], message: "Only the first finding has no previous finding" });
  }
  if ((value.position === value.count) !== (value.nextFindingId === null)) {
    context.addIssue({ code: "custom", path: ["nextFindingId"], message: "Only the last finding has no next finding" });
  }
});

export const issueDetailResponseSchema = z.object({
  scanStage: z.literal("completed"),
  projectId: entityIdSchema,
  scanId: entityIdSchema,
  commitSha: commitShaSchema,
  issue: issueSummarySchema,
  triage: publicTriageSchema,
  selectedFinding: selectedFindingSchema,
  navigation: findingNavigationSchema,
}).strict();

export const sourceExcerptItemSchema = z.object({
  kind: z.enum(["primary", "source", "propagation", "sink"]),
  excerpt: sourceExcerptSchema,
}).strict();

export const findingSourceResponseSchema = z.object({
  scanStage: z.literal("completed"),
  projectId: entityIdSchema,
  scanId: entityIdSchema,
  issueId: entityIdSchema,
  findingId: entityIdSchema,
  commitSha: commitShaSchema,
  excerpts: z.array(sourceExcerptItemSchema).min(1).max(MAX_ARRAY_ITEMS + 1),
}).strict().superRefine((value, context) => {
  if (value.excerpts.filter(({ kind }) => kind === "primary").length !== 1) {
    context.addIssue({ code: "custom", path: ["excerpts"], message: "Source response requires exactly one primary excerpt" });
  }
  if (new TextEncoder().encode(JSON.stringify(value.excerpts)).byteLength > MAX_SOURCE_CONTEXT_BYTES) {
    context.addIssue({ code: "custom", path: ["excerpts"], message: `Source excerpts exceed ${MAX_SOURCE_CONTEXT_BYTES} bytes` });
  }
});

export const healthResponseSchema = z.object({ status: z.literal("ok") }).strict();

export const apiErrorResponseSchema = z.object({
  error: z.object({
    code: z.string().regex(/^[a-z][a-z0-9_]{0,63}$/u),
    message: boundedText(300),
    details: z.array(z.object({ path: z.string().max(200), message: boundedText(300) }).strict()).max(20).optional(),
  }).strict(),
}).strict();

export type ProjectResource = z.infer<typeof projectResourceSchema>;
export type ScanResource = z.infer<typeof scanResourceSchema>;
export type IssueSummary = z.infer<typeof issueSummarySchema>;
export type IssueFilters = z.output<typeof issueListQuerySchema>;
export type IssueDetailResponse = z.infer<typeof issueDetailResponseSchema>;
export type FindingSourceResponse = z.infer<typeof findingSourceResponseSchema>;
