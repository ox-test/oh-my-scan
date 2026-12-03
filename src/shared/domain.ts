import { z } from "zod";

export const MAX_SAFE_ID = Number.MAX_SAFE_INTEGER;
export const MAX_SHORT_TEXT = 500;
export const MAX_LONG_TEXT = 20_000;
export const MAX_ARRAY_ITEMS = 512;
export const MAX_SARIF_BYTES = 1_000_000;
export const MAX_SOURCE_CONTEXT_BYTES = 500_000;
export const MAX_SOURCE_EXCERPT_LINES = 41;
export const MAX_SOURCE_LINE_LENGTH = 4_000;

const boundedText = (maximum = MAX_SHORT_TEXT) => z.string().trim().min(1).max(maximum);
const timestampSchema = z.string().datetime({ offset: true });

export const entityIdSchema = z.number().int().positive().max(MAX_SAFE_ID);
export const commitShaSchema = z.string().regex(/^[0-9a-f]{40}$/u);
export const sarifHashSchema = z.string().regex(/^[0-9a-f]{64}$/u);
export const confidenceSchema = z.enum(["low", "medium", "high"]);
export const severityLevelSchema = z.enum(["critical", "high", "medium", "low", "info"]);
export const triageVerdictSchema = z.enum(["TP", "FP", "Uncertain"]);
export const remediationOutcomeSchema = z.enum(["generated", "uncertain", "manual_required"]);

const canonicalRepositoryPattern = /^https:\/\/github\.com\/[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?\/[a-z0-9][a-z0-9._-]{0,99}$/u;
export const canonicalRepositoryUrlSchema = z.string()
  .regex(canonicalRepositoryPattern)
  .refine((value) => !value.endsWith(".git"), "Canonical repository URLs must not include the .git suffix");

export const publicGitHubUrlInputSchema = z.string().min(1).max(2_048).transform((value, context) => {
  const rawMatch = /^[hH][tT][tT][pP][sS]:\/\/[gG][iI][tT][hH][uU][bB]\.[cC][oO][mM]\/([^/?#\\]+)\/([^/?#\\]+)\/?$/u.exec(value);
  if (rawMatch === null || rawMatch[0] !== value) {
    context.addIssue({ code: "custom", message: "Expected a public GitHub HTTPS repository URL" });
    return z.NEVER;
  }
  const owner = rawMatch[1] ?? "";
  const repositoryWithSuffix = rawMatch[2] ?? "";
  const repository = repositoryWithSuffix.toLowerCase().endsWith(".git")
    ? repositoryWithSuffix.slice(0, -4)
    : repositoryWithSuffix;
  if (
    value !== value.trim()
    || value.includes("%")
    || !/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/u.test(owner)
    || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/u.test(repository)
    || repository === "."
    || repository === ".."
  ) {
    context.addIssue({ code: "custom", message: "Repository owner or name is invalid" });
    return z.NEVER;
  }
  const canonical = `https://github.com/${owner.toLowerCase()}/${repository.toLowerCase()}`;
  const parsedCanonical = canonicalRepositoryUrlSchema.safeParse(canonical);
  if (!parsedCanonical.success) {
    context.addIssue({ code: "custom", message: "Repository URL does not have a canonical identity" });
    return z.NEVER;
  }
  return parsedCanonical.data;
});

const containsAsciiControl = (value: string) => [...value].some((character) => {
  const codePoint = character.codePointAt(0) ?? 0;
  return codePoint <= 31 || codePoint === 127;
});

export const repositoryPathSchema = z.string().min(1).max(1_024).superRefine((value, context) => {
  if (
    containsAsciiControl(value)
    || value.includes("\\")
    || value.startsWith("/")
    || /^[A-Za-z]:/u.test(value)
    || value.split("/").some((segment) => segment === "" || segment === "." || segment === "..")
  ) {
    context.addIssue({ code: "custom", message: "Expected a safe repository-relative POSIX path" });
  }
});

const positiveIntegerSchema = z.number().int().positive().max(MAX_SAFE_ID);

export const sourceLocationSchema = z.object({
  file: repositoryPathSchema,
  line: positiveIntegerSchema,
  column: positiveIntegerSchema.optional(),
  endLine: positiveIntegerSchema.optional(),
  endColumn: positiveIntegerSchema.optional(),
}).strict().superRefine((value, context) => {
  if (value.endLine !== undefined && value.endLine < value.line) {
    context.addIssue({ code: "custom", path: ["endLine"], message: "endLine must not precede line" });
  }
  if (value.endLine === value.line && value.column !== undefined && value.endColumn !== undefined && value.endColumn < value.column) {
    context.addIssue({ code: "custom", path: ["endColumn"], message: "endColumn must not precede column" });
  }
});

export const evidenceLocationSchema = z.object({
  file: repositoryPathSchema,
  line: positiveIntegerSchema,
  explanation: boundedText(MAX_LONG_TEXT),
}).strict();

export const traceStepSchema = z.object({
  kind: z.enum(["source", "propagation", "sink"]),
  location: sourceLocationSchema,
  explanation: boundedText(MAX_LONG_TEXT).optional(),
}).strict();

export const sourceExcerptSchema = z.object({
  location: sourceLocationSchema,
  startLine: positiveIntegerSchema,
  lines: z.array(z.string().max(MAX_SOURCE_LINE_LENGTH)).min(1).max(MAX_SOURCE_EXCERPT_LINES),
}).strict().superRefine((value, context) => {
  const lastLine = value.startLine + value.lines.length - 1;
  if (value.location.line < value.startLine || value.location.line > lastLine) {
    context.addIssue({ code: "custom", path: ["lines"], message: "Source excerpt must contain its referenced location" });
  }
});

export const sourceContextSchema = z.object({
  excerpts: z.array(sourceExcerptSchema).min(1).max(MAX_ARRAY_ITEMS),
}).strict().superRefine((value, context) => {
  if (new TextEncoder().encode(JSON.stringify(value)).byteLength > MAX_SOURCE_CONTEXT_BYTES) {
    context.addIssue({ code: "custom", message: `Source context exceeds ${MAX_SOURCE_CONTEXT_BYTES} bytes` });
  }
});

export const severityTaxonomySchema = z.object({
  critical: boundedText(MAX_LONG_TEXT), high: boundedText(MAX_LONG_TEXT), medium: boundedText(MAX_LONG_TEXT),
  low: boundedText(MAX_LONG_TEXT), info: boundedText(MAX_LONG_TEXT),
}).strict();

export const projectSecurityModelSchema = z.object({
  domains: z.array(z.object({ name: boundedText(), impactTags: z.array(boundedText()).min(1).max(MAX_ARRAY_ITEMS) }).strict()).min(1).max(MAX_ARRAY_ITEMS),
  applicableCwes: z.array(z.string().regex(/^CWE-\d+$/u)).min(1).max(MAX_ARRAY_ITEMS),
  severityTaxonomy: severityTaxonomySchema,
  assessmentRules: z.array(boundedText(MAX_LONG_TEXT)).min(1).max(MAX_ARRAY_ITEMS),
}).strict().superRefine((value, context) => {
  if (new Set(value.domains.map(({ name }) => name)).size !== value.domains.length) {
    context.addIssue({ code: "custom", path: ["domains"], message: "Domain names must be unique" });
  }
  if (new Set(value.applicableCwes).size !== value.applicableCwes.length) {
    context.addIssue({ code: "custom", path: ["applicableCwes"], message: "Applicable CWEs must be unique" });
  }
});

const projectBaseSchema = z.object({ id: entityIdSchema, name: boundedText(200), repositoryUrl: canonicalRepositoryUrlSchema, createdAt: timestampSchema });
export const projectStageSchema = z.enum(["queued", "downloading", "identifying_security_model", "saving", "completed", "failed"]);
export const projectSchema = z.discriminatedUnion("stage", [
  projectBaseSchema.extend({ stage: z.literal("queued"), securityModel: z.null(), error: z.null() }).strict(),
  projectBaseSchema.extend({ stage: z.literal("downloading"), securityModel: z.null(), error: z.null() }).strict(),
  projectBaseSchema.extend({ stage: z.literal("identifying_security_model"), securityModel: z.null(), error: z.null() }).strict(),
  projectBaseSchema.extend({ stage: z.literal("saving"), securityModel: projectSecurityModelSchema, error: z.null() }).strict(),
  projectBaseSchema.extend({ stage: z.literal("completed"), securityModel: projectSecurityModelSchema, error: z.null() }).strict(),
  projectBaseSchema.extend({ stage: z.literal("failed"), securityModel: projectSecurityModelSchema.nullable(), error: boundedText(MAX_LONG_TEXT) }).strict(),
]);

export const scanStageSchema = z.enum(["queued", "downloading", "scanning", "uploading_findings", "importing_project_data", "triaging", "saving_triage_results", "remediating", "saving", "completed", "failed"]);
const scanBaseSchema = z.object({ id: entityIdSchema, projectId: entityIdSchema, createdAt: timestampSchema });
const scanBeforeSha = (stage: "queued" | "downloading") => scanBaseSchema.extend({ stage: z.literal(stage), commitSha: commitShaSchema.nullable(), error: z.null() }).strict();
const scanWithSha = <T extends "scanning" | "uploading_findings" | "importing_project_data" | "triaging" | "saving_triage_results" | "remediating" | "saving" | "completed">(stage: T) => scanBaseSchema.extend({ stage: z.literal(stage), commitSha: commitShaSchema, error: z.null() }).strict();
export const scanSchema = z.discriminatedUnion("stage", [
  scanBeforeSha("queued"), scanBeforeSha("downloading"), scanWithSha("scanning"), scanWithSha("uploading_findings"),
  scanWithSha("importing_project_data"), scanWithSha("triaging"), scanWithSha("saving_triage_results"),
  scanWithSha("remediating"), scanWithSha("saving"), scanWithSha("completed"),
  scanBaseSchema.extend({ stage: z.literal("failed"), commitSha: commitShaSchema.nullable(), error: boundedText(MAX_LONG_TEXT) }).strict(),
]);

export const issueMetadataSchema = z.object({ ruleId: boundedText(), cwe: z.string().regex(/^CWE-\d+$/u), title: boundedText(), description: boundedText(MAX_LONG_TEXT) }).strict();
export const canonicalSarifSchema = z.record(z.string(), z.json()).superRefine((value, context) => {
  if (new TextEncoder().encode(JSON.stringify(value)).byteLength > MAX_SARIF_BYTES) {
    context.addIssue({ code: "custom", message: `Canonical SARIF exceeds ${MAX_SARIF_BYTES} bytes` });
  }
});

export const scannerEvidenceInputSchema = z.object({
  fingerprint: boundedText(1_024), sarif: canonicalSarifSchema, issueMetadata: issueMetadataSchema,
  primaryLocation: sourceLocationSchema, trace: z.array(traceStepSchema).max(MAX_ARRAY_ITEMS).optional(),
}).strict();

export const normalizedFindingEvidenceStructuralSchema = scannerEvidenceInputSchema.extend({ sarifHash: sarifHashSchema }).strict().brand<"NormalizedFindingEvidence">();

export const issueSchema = z.object({ id: entityIdSchema, projectId: entityIdSchema, fingerprint: boundedText(1_024), firstSeenScanId: entityIdSchema, ...issueMetadataSchema.shape, createdAt: timestampSchema }).strict();
export const persistedFindingStructuralSchema = z.object({ id: entityIdSchema, issueId: entityIdSchema, sarifHash: sarifHashSchema, sarif: canonicalSarifSchema, createdAt: timestampSchema }).strict();
export const scanFindingSchema = z.object({ scanId: entityIdSchema, findingId: entityIdSchema }).strict();

export type ProjectSecurityModel = z.infer<typeof projectSecurityModelSchema>;
export type Project = z.infer<typeof projectSchema>;
export type Scan = z.infer<typeof scanSchema>;
export type Issue = z.infer<typeof issueSchema>;
export type ScanFinding = z.infer<typeof scanFindingSchema>;
export type ScannerEvidenceInput = z.input<typeof scannerEvidenceInputSchema>;
export type NormalizedFindingEvidence = z.infer<typeof normalizedFindingEvidenceStructuralSchema>;
export type PersistedFinding = z.infer<typeof persistedFindingStructuralSchema>;
export type SourceContext = z.infer<typeof sourceContextSchema>;
export type SourceExcerpt = z.infer<typeof sourceExcerptSchema>;
