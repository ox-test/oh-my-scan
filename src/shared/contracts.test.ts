import { describe, expect, it } from "vitest";
import {
  MAX_ARRAY_ITEMS,
  MAX_LONG_TEXT,
  MAX_SARIF_BYTES,
  MAX_SOURCE_CONTEXT_BYTES,
  MAX_SOURCE_EXCERPT_LINES,
  MAX_SOURCE_LINE_LENGTH,
  canonicalRepositoryUrlSchema,
  canonicalSarifSchema,
  entityIdSchema,
  projectSchema,
  projectSecurityModelSchema,
  publicGitHubUrlInputSchema,
  repositoryPathSchema,
  scanSchema,
  scannerEvidenceInputSchema,
  sourceContextSchema,
  sourceExcerptSchema,
} from "./domain.js";
import {
  fpTriageOutputSchema,
  generatedRemediationModelOutputSchema,
  generatedRemediationOutputSchema,
  manualRequiredRemediationModelOutputSchema,
  manualRequiredRemediationOutputSchema,
  remediationRequestSchema,
  remediationResultSchema,
  securityModelRequestSchema,
  triageRequestSchema,
  triageResultSchema,
  uncertainRemediationModelOutputSchema,
  uncertainRemediationOutputSchema,
  uncertainTriageOutputSchema,
} from "./provider-contracts.js";
import {
  findingNavigationSchema,
  findingSourceRouteParamsSchema,
  findingSourceResponseSchema,
  issueDetailQuerySchema,
  issueDetailResponseSchema,
  issueListQuerySchema,
  issuesResponseSchema,
  projectResourceSchema,
  registerProjectRequestSchema,
  scanRouteParamsSchema,
  scanResourceSchema,
} from "./api-contracts.js";

const createdAt = "2026-12-01T12:00:00.000Z";
const commitSha = "a".repeat(40);
const sarifHash = "b".repeat(64);
const primaryLocation = { file: "src/index.ts", line: 4, column: 3 };
const issueMetadata = { ruleId: "javascript.security.eval", cwe: "CWE-95", title: "Dynamic evaluation", description: "Input may reach eval." };
const securityModel = {
  domains: [{ name: "Runtime", impactTags: ["runtime-integrity"] }],
  applicableCwes: ["CWE-95"],
  severityTaxonomy: { critical: "Complete compromise.", high: "Substantial impact.", medium: "Material impact.", low: "Limited impact.", info: "Hardening." },
  assessmentRules: ["Treat arbitrary code execution as critical."],
};
const evidence = [{ file: "src/index.ts", line: 4, explanation: "Input reaches eval." }];
const severity = { level: "critical" as const, confidence: "high" as const, rationale: "Code execution.", impact: "Runtime compromise.", impactTags: ["runtime-integrity"] };
const tpTriage = {
  reachability: { verdict: "TP" as const, confidence: "high" as const, rationale: "Reachable handler.", evidence, relevantCodeLocations: evidence, prerequisites: ["Attacker input."] },
  severity,
};
const fpTriage = {
  reachability: { verdict: "FP" as const, confidence: "high" as const, rationale: "Dead code.", evidence, relevantCodeLocations: evidence, prerequisites: [] },
  severity: null,
};
const uncertainTriage = {
  reachability: { verdict: "Uncertain" as const, confidence: "low" as const, rationale: "Registration unknown.", evidence: [], relevantCodeLocations: evidence, prerequisites: [], uncertaintyOrMissingContext: "Runtime registration." },
  severity,
};
const remediationBase = { remediationConfidence: "high" as const, remediationExplanation: "Use a parser.", limitations: [] };
const patchFields = {
  proposedDiff: "--- a/src/index.ts\n+++ b/src/index.ts\n@@ -4 +4 @@\n-eval(input)\n+parse(input)",
  whatChanged: "Removed eval.", howThisAddressesIssue: "Input is no longer executed.", validationRecommendations: ["Run tests."],
};
const generated = { outcome: "generated" as const, ...remediationBase, ...patchFields };

describe("domain identity, URL, path, and bounds contracts", () => {
  it("requires positive safe integer IDs", () => {
    expect(entityIdSchema.parse(1)).toBe(1);
    for (const invalid of [0, -1, 1.5, "1", Number.MAX_SAFE_INTEGER + 1]) expect(entityIdSchema.safeParse(invalid).success).toBe(false);
  });

  it("accepts and canonicalizes only public GitHub HTTPS repositories", () => {
    expect(publicGitHubUrlInputSchema.parse("https://GitHub.com/Owner/Repo.git/")).toBe("https://github.com/owner/repo");
    expect(publicGitHubUrlInputSchema.parse("HTTPS://GITHUB.COM/Owner/Repo.git/")).toBe("https://github.com/owner/repo");
    expect(canonicalRepositoryUrlSchema.parse("https://github.com/owner/repo")).toBe("https://github.com/owner/repo");
    expect(canonicalRepositoryUrlSchema.safeParse("https://github.com/owner/repo.git").success).toBe(false);
    expect(registerProjectRequestSchema.parse({ name: "Example", repositoryUrl: "https://github.com/owner/repo" }).repositoryUrl).toBe("https://github.com/owner/repo");
    for (const invalid of [
      "http://github.com/owner/repo", "https://gitlab.com/owner/repo", "https://user@github.com/owner/repo",
      "https://github.com:443/owner/repo", "https://github.com/owner/repo?q=1", "https://github.com/owner/repo#x",
      "https://github.com/owner/repo/extra", "https://github.com/owner//repo", "https://github.com/owner/%2e%2e",
      "https://github.com/owner/repo.git.git",
      "https://github.com/-owner/repo", "https://github.com/owner-/repo", " https://github.com/owner/repo",
      "https://github.com/owner/repo?", "https://github.com/owner/repo#",
      "https://github.com/owner/repo\\extra", "https://github.com/owner\\repo/name",
      "https://github.com/owner/x/../repo", "https://github.com/owner/./repo",
      "httpſ://github.com/owner/repo",
    ]) expect(publicGitHubUrlInputSchema.safeParse(invalid).success, invalid).toBe(false);
  });

  it("rejects traversal, absolute paths, unknown fields, and every ASCII control/DEL", () => {
    expect(repositoryPathSchema.parse("src/nested/index.ts")).toBe("src/nested/index.ts");
    for (const invalid of ["../secret", "src/../secret", "/etc/passwd", "C:/secret", "src\\file", "src//file", "./src/file"]) {
      expect(repositoryPathSchema.safeParse(invalid).success, invalid).toBe(false);
    }
    for (let code = 0; code <= 31; code += 1) expect(repositoryPathSchema.safeParse(`src/a${String.fromCharCode(code)}b`).success, String(code)).toBe(false);
    expect(repositoryPathSchema.safeParse(`src/a${String.fromCharCode(127)}b`).success).toBe(false);
    expect(scannerEvidenceInputSchema.safeParse({ fingerprint: "f", sarif: {}, issueMetadata, primaryLocation, sarifHash }).success).toBe(false);
  });

  it("bounds source context/excerpts and validates selected lines", () => {
    const excerpt = { location: primaryLocation, startLine: 3, lines: ["before", "eval(input)"] };
    expect(sourceExcerptSchema.safeParse(excerpt).success).toBe(true);
    expect(sourceContextSchema.safeParse({ excerpts: [excerpt] }).success).toBe(true);
    expect(sourceExcerptSchema.safeParse({ ...excerpt, startLine: 5 }).success).toBe(false);
    expect(sourceContextSchema.safeParse({ excerpts: [] }).success).toBe(false);
    expect(sourceExcerptSchema.safeParse({ ...excerpt, extra: true }).success).toBe(false);
    expect(sourceExcerptSchema.safeParse({ ...excerpt, lines: Array.from({ length: MAX_SOURCE_EXCERPT_LINES + 1 }, () => "line") }).success).toBe(false);
    expect(sourceExcerptSchema.safeParse({ ...excerpt, lines: ["x".repeat(MAX_SOURCE_LINE_LENGTH + 1)] }).success).toBe(false);
    const oversizedContext = {
      excerpts: Array.from({ length: Math.ceil(MAX_SOURCE_CONTEXT_BYTES / MAX_SOURCE_LINE_LENGTH) + 1 }, () => ({
        location: { file: "src/index.ts", line: 1 }, startLine: 1, lines: ["x".repeat(MAX_SOURCE_LINE_LENGTH)],
      })),
    };
    expect(sourceContextSchema.safeParse(oversizedContext).success).toBe(false);
  });

  it("bounds canonical SARIF bytes and model-controlled strings and arrays", () => {
    expect(canonicalSarifSchema.safeParse({ payload: "x".repeat(MAX_SARIF_BYTES + 1) }).success).toBe(false);
    expect(projectSecurityModelSchema.safeParse({ ...securityModel, assessmentRules: ["x".repeat(MAX_LONG_TEXT + 1)] }).success).toBe(false);
    expect(projectSecurityModelSchema.safeParse({
      ...securityModel,
      applicableCwes: Array.from({ length: MAX_ARRAY_ITEMS + 1 }, (_, index) => `CWE-${index + 1}`),
    }).success).toBe(false);
  });

  it("keeps AI security-model output strict and free of identity/lifecycle fields", () => {
    expect(projectSecurityModelSchema.safeParse(securityModel).success).toBe(true);
    for (const forbidden of [{ id: 1 }, { stage: "completed" }, { generatedAt: createdAt }]) {
      expect(projectSecurityModelSchema.safeParse({ ...securityModel, ...forbidden }).success).toBe(false);
    }
    expect(projectSecurityModelSchema.safeParse({ ...securityModel, domains: [...securityModel.domains, securityModel.domains[0]] }).success).toBe(false);
  });
});

describe("complete lifecycle matrix", () => {
  const projectBase = { id: 1, name: "Example", repositoryUrl: "https://github.com/example/project", createdAt };
  const projectCases = [
    ["queued", null], ["downloading", null], ["identifying_security_model", null],
    ["saving", securityModel], ["completed", securityModel], ["failed", null], ["failed", securityModel],
  ] as const;
  for (const [stage, model] of projectCases) {
    it(`accepts project stage ${stage} with its valid nullability`, () => {
      expect(projectSchema.safeParse({ ...projectBase, stage, securityModel: model, error: stage === "failed" ? "Failed." : null }).success).toBe(true);
    });
  }
  it("rejects invalid project lifecycle combinations and unknown fields", () => {
    expect(projectSchema.safeParse({ ...projectBase, stage: "completed", securityModel: null, error: null }).success).toBe(false);
    expect(projectSchema.safeParse({ ...projectBase, stage: "queued", securityModel: null, error: "bad" }).success).toBe(false);
    expect(projectSchema.safeParse({ ...projectBase, stage: "failed", securityModel: null, error: null }).success).toBe(false);
    expect(projectSchema.safeParse({ ...projectBase, stage: "queued", securityModel: null, error: null, extra: true }).success).toBe(false);
  });

  it("rejects invalid nullability for every project stage", () => {
    for (const stage of ["queued", "downloading", "identifying_security_model"] as const) {
      expect(projectSchema.safeParse({ ...projectBase, stage, securityModel, error: null }).success, stage).toBe(false);
      expect(projectSchema.safeParse({ ...projectBase, stage, securityModel: null, error: "bad" }).success, stage).toBe(false);
    }
    for (const stage of ["saving", "completed"] as const) {
      expect(projectSchema.safeParse({ ...projectBase, stage, securityModel: null, error: null }).success, stage).toBe(false);
      expect(projectSchema.safeParse({ ...projectBase, stage, securityModel, error: "bad" }).success, stage).toBe(false);
    }
    expect(projectSchema.safeParse({ ...projectBase, stage: "failed", securityModel: null, error: null }).success).toBe(false);
  });

  const stages = ["queued", "downloading", "scanning", "uploading_findings", "importing_project_data", "triaging", "saving_triage_results", "remediating", "saving", "completed", "failed"] as const;
  for (const stage of stages) {
    it(`accepts scan stage ${stage} with its valid nullability`, () => {
      expect(scanSchema.safeParse({ id: 1, projectId: 1, createdAt, stage, commitSha: stage === "queued" || stage === "downloading" ? null : commitSha, error: stage === "failed" ? "Failed." : null }).success).toBe(true);
    });
  }
  it("rejects invalid scan lifecycle combinations", () => {
    expect(scanSchema.safeParse({ id: 1, projectId: 1, createdAt, stage: "scanning", commitSha: null, error: null }).success).toBe(false);
    expect(scanSchema.safeParse({ id: 1, projectId: 1, createdAt, stage: "completed", commitSha, error: "bad" }).success).toBe(false);
    expect(scanSchema.safeParse({ id: 1, projectId: 1, createdAt, stage: "failed", commitSha, error: null }).success).toBe(false);
  });

  it("rejects invalid nullability for every scan stage", () => {
    for (const stage of ["queued", "downloading"] as const) {
      expect(scanSchema.safeParse({ id: 1, projectId: 1, createdAt, stage, commitSha: null, error: "bad" }).success, stage).toBe(false);
    }
    for (const stage of ["scanning", "uploading_findings", "importing_project_data", "triaging", "saving_triage_results", "remediating", "saving", "completed"] as const) {
      expect(scanSchema.safeParse({ id: 1, projectId: 1, createdAt, stage, commitSha: null, error: null }).success, stage).toBe(false);
      expect(scanSchema.safeParse({ id: 1, projectId: 1, createdAt, stage, commitSha, error: "bad" }).success, stage).toBe(false);
    }
    expect(scanSchema.safeParse({ id: 1, projectId: 1, createdAt, stage: "failed", commitSha: null, error: null }).success).toBe(false);
  });
});

describe("provider and persisted-result contracts", () => {
  it("enforces TP, FP, and Uncertain verdict shapes and index agreement", () => {
    expect(triageResultSchema.safeParse({ issueId: 1, verdict: "TP", severity: "critical", impactTags: ["runtime-integrity"], result: tpTriage }).success).toBe(true);
    expect(fpTriageOutputSchema.safeParse(fpTriage).success).toBe(true);
    expect(triageResultSchema.safeParse({ issueId: 1, verdict: "FP", severity: null, impactTags: null, result: fpTriage }).success).toBe(true);
    expect(uncertainTriageOutputSchema.safeParse(uncertainTriage).success).toBe(true);
    expect(triageResultSchema.safeParse({ issueId: 1, verdict: "Uncertain", severity: "critical", impactTags: ["runtime-integrity"], result: uncertainTriage }).success).toBe(true);
    expect(triageResultSchema.safeParse({ issueId: 1, verdict: "TP", severity: "low", impactTags: ["runtime-integrity"], result: tpTriage }).success).toBe(false);
    expect(triageResultSchema.safeParse({ issueId: 1, verdict: "FP", severity: "low", impactTags: [], result: fpTriage }).success).toBe(false);
    expect(uncertainTriageOutputSchema.safeParse({ ...uncertainTriage, reachability: { ...uncertainTriage.reachability, uncertaintyOrMissingContext: undefined } }).success).toBe(false);
  });

  it("enforces all remediation outcome unions and persisted outcome agreement", () => {
    const uncertain = { outcome: "uncertain" as const, ...remediationBase, ...patchFields, uncertaintyOrMissingContext: "Grammar unknown." };
    const manual = { outcome: "manual_required" as const, ...remediationBase, whyNotGenerated: "No grounded replacement." };
    const generatedMetadata = {
      outcome: generated.outcome,
      ...remediationBase,
      whatChanged: patchFields.whatChanged,
      howThisAddressesIssue: patchFields.howThisAddressesIssue,
      validationRecommendations: patchFields.validationRecommendations,
    };
    const uncertainMetadata = {
      ...generatedMetadata,
      outcome: uncertain.outcome,
      uncertaintyOrMissingContext: uncertain.uncertaintyOrMissingContext,
    };
    expect(generatedRemediationModelOutputSchema.safeParse(generatedMetadata).success).toBe(true);
    expect(uncertainRemediationModelOutputSchema.safeParse(uncertainMetadata).success).toBe(true);
    expect(manualRequiredRemediationModelOutputSchema.safeParse(manual).success).toBe(true);
    expect(generatedRemediationModelOutputSchema.safeParse(generated).success).toBe(false);
    expect(generatedRemediationOutputSchema.safeParse(generated).success).toBe(true);
    expect(uncertainRemediationOutputSchema.safeParse(uncertain).success).toBe(true);
    expect(manualRequiredRemediationOutputSchema.safeParse(manual).success).toBe(true);
    expect(generatedRemediationOutputSchema.safeParse({ ...generated, whyNotGenerated: "wrong" }).success).toBe(false);
    expect(uncertainRemediationOutputSchema.safeParse({ ...uncertain, uncertaintyOrMissingContext: undefined }).success).toBe(false);
    expect(manualRequiredRemediationOutputSchema.safeParse({ ...manual, ...patchFields }).success).toBe(false);
    expect(remediationResultSchema.safeParse({ findingId: 1, outcome: "generated", result: generated }).success).toBe(true);
    expect(remediationResultSchema.safeParse({ findingId: 1, outcome: "manual_required", result: generated }).success).toBe(false);
  });

  it("accepts remediation only with TP triage", () => {
    const request = { findingSarif: {}, validatedTriageResult: tpTriage };
    expect(remediationRequestSchema.safeParse(request).success).toBe(true);
    expect(remediationRequestSchema.safeParse({ ...request, validatedTriageResult: fpTriage }).success).toBe(false);
    expect(remediationRequestSchema.safeParse({ ...request, findingSourceContext: { excerpts: [] } }).success).toBe(false);
  });

  it("bounds provider diff/arrays and rejects unknown request/result fields", () => {
    expect(generatedRemediationOutputSchema.safeParse({ ...generated, proposedDiff: "x".repeat(250_001) }).success).toBe(false);
    expect(generatedRemediationOutputSchema.safeParse({ ...generated, limitations: Array.from({ length: MAX_ARRAY_ITEMS + 1 }, () => "limit") }).success).toBe(false);
    expect(securityModelRequestSchema.safeParse({ repositorySource: "source", projectId: 1 }).success).toBe(false);
    const triageRequest = { projectSecurityModel: securityModel, issueFindingsSarif: [{}] };
    expect(triageRequestSchema.safeParse({ ...triageRequest, provider: "codex" }).success).toBe(false);
    expect(triageRequestSchema.safeParse({ ...triageRequest, issueSourceContext: { excerpts: [] } }).success).toBe(false);
    expect(triageResultSchema.safeParse({ issueId: 1, verdict: "TP", severity: "critical", impactTags: ["runtime-integrity"], result: tpTriage, rawOutput: "secret" }).success).toBe(false);
  });
});

describe("completed-only TP public API contracts", () => {
  const completedScan = { id: 2, projectId: 1, createdAt, stage: "completed" as const, commitSha, error: null };
  const issue = { id: 3, ...issueMetadata, status: "new" as const, severity: "critical" as const, severityConfidence: "high" as const, impactTags: ["runtime-integrity"], primaryLocation };
  const publicTriage = { reachability: { confidence: "high" as const, rationale: "Reachable.", evidence, relevantCodeLocations: evidence, prerequisites: [] }, severity };
  const detail = {
    scanStage: "completed" as const, projectId: 1, scanId: 2, commitSha, issue, triage: publicTriage,
    selectedFinding: { id: 4, sarifHash, primaryLocation, remediation: generated },
    navigation: { position: 1, count: 1, previousFindingId: null, nextFindingId: null },
  };

  it("requires 0/0 when no latest completed scan exists", () => {
    const project = { id: 1, name: "Example", repositoryUrl: "https://github.com/example/project", createdAt, stage: "queued" as const, error: null };
    expect(projectResourceSchema.safeParse({ project, latestCompletedScanId: null, counts: { newCount: 0, openCount: 0 } }).success).toBe(true);
    expect(projectResourceSchema.safeParse({ project, latestCompletedScanId: null, counts: { newCount: 1, openCount: 0 } }).success).toBe(false);
    expect(projectResourceSchema.safeParse({ project: { ...project, securityModel }, latestCompletedScanId: null, counts: { newCount: 0, openCount: 0 } }).success).toBe(false);
  });

  it("strictly parses route IDs and repeated issue filters", () => {
    expect(scanRouteParamsSchema.parse({ projectId: "1", scanId: "2" })).toEqual({ projectId: 1, scanId: 2 });
    expect(findingSourceRouteParamsSchema.safeParse({ projectId: "1", scanId: "2", issueId: "3", findingId: "4" }).success).toBe(true);
    for (const projectId of ["0", "01", "-1", "1.0", String(Number.MAX_SAFE_INTEGER + 1)]) {
      expect(scanRouteParamsSchema.safeParse({ projectId, scanId: "2" }).success, projectId).toBe(false);
    }
    expect(issueListQuerySchema.parse({
      status: ["new", "open"],
      severity: "critical",
      impactTag: ["runtime", "integrity"],
    })).toEqual({
      statuses: ["new", "open"],
      severities: ["critical"],
      impactTags: ["runtime", "integrity"],
    });
    expect(issueListQuerySchema.safeParse({ status: ["new", "new"] }).success).toBe(false);
    expect(issueListQuerySchema.safeParse({ unknown: "value" }).success).toBe(false);
    expect(issueDetailQuerySchema.parse({ findingId: "4" })).toEqual({ findingId: 4 });
    expect(issueDetailQuerySchema.safeParse({ findingId: ["4", "5"] }).success).toBe(false);
  });

  it("requires numeric scan counts only for completed scans across every stage", () => {
    expect(scanResourceSchema.safeParse({ scan: completedScan, newCount: 1, openCount: 2 }).success).toBe(true);
    expect(scanResourceSchema.safeParse({ scan: completedScan, newCount: null, openCount: null }).success).toBe(false);
    for (const stage of ["queued", "downloading", "scanning", "uploading_findings", "importing_project_data", "triaging", "saving_triage_results", "remediating", "saving", "failed"] as const) {
      const scan = { id: 3, projectId: 1, createdAt, stage, commitSha: stage === "queued" || stage === "downloading" ? null : commitSha, error: stage === "failed" ? "Failed." : null };
      expect(scanResourceSchema.safeParse({ scan, newCount: null, openCount: null }).success, stage).toBe(true);
      expect(scanResourceSchema.safeParse({ scan, newCount: 0, openCount: 0 }).success, stage).toBe(false);
    }
  });

  it("requires literal completed stage and exposes neither verdict nor source in persisted issue responses", () => {
    const list = { scanStage: "completed", projectId: 1, scanId: 2, counts: { newCount: 1, openCount: 0 }, availableImpactTags: ["runtime-integrity"], filteredCount: 1, items: [issue] };
    expect(issuesResponseSchema.safeParse(list).success).toBe(true);
    expect(issuesResponseSchema.safeParse({ ...list, scanStage: "saving" }).success).toBe(false);
    expect(issueDetailResponseSchema.safeParse(detail).success).toBe(true);
    expect(issueDetailResponseSchema.safeParse({ ...detail, scanStage: "failed" }).success).toBe(false);
    expect(issueDetailResponseSchema.safeParse({ ...detail, verdict: "TP" }).success).toBe(false);
    expect(issueDetailResponseSchema.safeParse({ ...detail, sourceExcerpts: [] }).success).toBe(false);
    expect(issueDetailResponseSchema.safeParse({ ...detail, selectedFinding: { ...detail.selectedFinding, trace: [] } }).success).toBe(true);
  });

  it("models exact-SHA source separately and completed-only", () => {
    const source = { scanStage: "completed", projectId: 1, scanId: 2, issueId: 3, findingId: 4, commitSha, excerpts: [{ kind: "primary", excerpt: { location: primaryLocation, startLine: 4, lines: ["eval(input)"] } }] };
    expect(findingSourceResponseSchema.safeParse(source).success).toBe(true);
    expect(findingSourceResponseSchema.safeParse({
      ...source,
      excerpts: [
        ...source.excerpts,
        { kind: "source", excerpt: { location: primaryLocation, startLine: 4, lines: ["input"] } },
        { kind: "propagation", excerpt: { location: primaryLocation, startLine: 4, lines: ["forward(input)"] } },
        { kind: "sink", excerpt: { location: primaryLocation, startLine: 4, lines: ["eval(input)"] } },
      ],
    }).success).toBe(true);
    expect(findingSourceResponseSchema.safeParse({ ...source, scanStage: "saving" }).success).toBe(false);
    expect(findingSourceResponseSchema.safeParse({ ...source, localCheckoutPath: "/tmp/repo" }).success).toBe(false);
    expect(findingSourceResponseSchema.safeParse({ ...source, excerpts: [{ kind: "sink", excerpt: source.excerpts[0].excerpt }] }).success).toBe(false);
    expect(findingSourceResponseSchema.safeParse({ ...source, excerpts: [...source.excerpts, { kind: "primary", excerpt: source.excerpts[0].excerpt }] }).success).toBe(false);
    expect(findingSourceResponseSchema.safeParse({
      ...source,
      excerpts: [
        ...source.excerpts,
        ...Array.from({ length: Math.ceil(MAX_SOURCE_CONTEXT_BYTES / MAX_SOURCE_LINE_LENGTH) + 1 }, () => ({
          kind: "propagation" as const,
          excerpt: { location: { file: "src/index.ts", line: 1 }, startLine: 1, lines: ["x".repeat(MAX_SOURCE_LINE_LENGTH)] },
        })),
      ],
    }).success).toBe(false);
  });

  it("rejects bounded API model strings, arrays, and unknown response fields", () => {
    const list = { scanStage: "completed", projectId: 1, scanId: 2, counts: { newCount: 1, openCount: 0 }, availableImpactTags: ["runtime-integrity"], filteredCount: 1, items: [issue] };
    expect(issuesResponseSchema.safeParse({ ...list, items: [{ ...issue, title: "x".repeat(501) }] }).success).toBe(false);
    expect(issuesResponseSchema.safeParse({ ...list, availableImpactTags: Array.from({ length: MAX_ARRAY_ITEMS + 1 }, () => "tag") }).success).toBe(false);
    expect(issuesResponseSchema.safeParse({ ...list, rawProviderOutput: {} }).success).toBe(false);
  });

  it("enforces all navigation states and rejects impossible combinations", () => {
    const valid = [
      { position: 1, count: 1, previousFindingId: null, nextFindingId: null },
      { position: 1, count: 3, previousFindingId: null, nextFindingId: 2 },
      { position: 2, count: 3, previousFindingId: 1, nextFindingId: 3 },
      { position: 3, count: 3, previousFindingId: 2, nextFindingId: null },
    ];
    for (const navigation of valid) expect(findingNavigationSchema.safeParse(navigation).success).toBe(true);
    const invalid = [
      { position: 2, count: 1, previousFindingId: 1, nextFindingId: null },
      { position: 2, count: 3, previousFindingId: null, nextFindingId: 3 },
      { position: 2, count: 3, previousFindingId: 1, nextFindingId: null },
      { position: 1, count: 3, previousFindingId: 1, nextFindingId: 2 },
      { position: 3, count: 3, previousFindingId: 2, nextFindingId: 4 },
      { position: 0, count: 0, previousFindingId: null, nextFindingId: null },
    ];
    for (const navigation of invalid) expect(findingNavigationSchema.safeParse(navigation).success).toBe(false);
  });
});
