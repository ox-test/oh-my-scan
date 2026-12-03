import { z } from "zod";
import {
  issueSchema,
  projectSchema,
  scanFindingSchema,
  scanSchema,
} from "../../shared/domain.js";
import {
  remediationResultSchema,
  triageResultSchema,
} from "../../shared/provider-contracts.js";
import { parsePersistedFinding } from "../normalization.js";

export type DatabaseRow = Record<string, unknown>;

const jsonTextSchema = z.string().transform((value, context): unknown => {
  try {
    return JSON.parse(value) as unknown;
  } catch {
    context.addIssue({ code: "custom", message: "Invalid persisted JSON" });
    return z.NEVER;
  }
});

const nullableJson = (value: unknown): unknown => value === null ? null : jsonTextSchema.parse(value);

export function decodeProjectRow(row: DatabaseRow) {
  return projectSchema.parse({
    id: row.id,
    name: row.name,
    repositoryUrl: row.repository_url,
    stage: row.stage,
    securityModel: nullableJson(row.security_model),
    error: row.error,
    createdAt: row.created_at,
  });
}

export function decodeScanRow(row: DatabaseRow) {
  return scanSchema.parse({
    id: row.id,
    projectId: row.project_id,
    commitSha: row.commit_sha,
    stage: row.stage,
    error: row.error,
    createdAt: row.created_at,
  });
}

export function decodeIssueRow(row: DatabaseRow) {
  return issueSchema.parse({
    id: row.id,
    projectId: row.project_id,
    fingerprint: row.fingerprint,
    firstSeenScanId: row.first_seen_scan_id,
    ruleId: row.rule_id,
    cwe: row.cwe,
    title: row.title,
    description: row.description,
    createdAt: row.created_at,
  });
}

export function decodeFindingRow(row: DatabaseRow) {
  return parsePersistedFinding({
    id: row.id,
    issueId: row.issue_id,
    sarifHash: row.sarif_hash,
    sarif: jsonTextSchema.parse(row.sarif),
    createdAt: row.created_at,
  });
}

export function decodeScanFindingRow(row: DatabaseRow) {
  return scanFindingSchema.parse({ scanId: row.scan_id, findingId: row.finding_id });
}

export function decodeTriageResultRow(row: DatabaseRow) {
  return triageResultSchema.parse({
    issueId: row.issue_id,
    verdict: row.verdict,
    severity: row.severity,
    impactTags: nullableJson(row.impact_tags),
    result: jsonTextSchema.parse(row.result),
  });
}

export function decodeRemediationResultRow(row: DatabaseRow) {
  return remediationResultSchema.parse({
    findingId: row.finding_id,
    outcome: row.outcome,
    result: jsonTextSchema.parse(row.result),
  });
}
