import {
  issueDetailResponseSchema,
  issuesResponseSchema,
  type IssueDetailResponse,
  type IssueFilters,
} from "../../shared/api-contracts.js";
import { entityIdSchema } from "../../shared/domain.js";
import type { PersistencePort } from "../ports.js";
import { StateRepositoryError } from "../store/errors.js";
import { IssueServiceError } from "./errors.js";

export type IssueServicePersistence = Pick<
  PersistencePort,
  "getScanResource" | "listVisibleIssues" | "getVisibleIssue"
>;

const parseId = (value: unknown): number => {
  const parsed = entityIdSchema.safeParse(value);
  if (!parsed.success) throw new IssueServiceError("invalid_request");
  return parsed.data;
};

function mapStoreFailure(error: unknown): IssueServiceError {
  if (error instanceof StateRepositoryError) {
    if (error.code === "not_found") return new IssueServiceError("not_found");
    if (error.code === "invalid_state") return new IssueServiceError("scan_not_completed");
  }
  return new IssueServiceError("unavailable");
}

export class IssueService {
  constructor(private readonly persistence: IssueServicePersistence) {}

  list(projectInput: unknown, scanInput: unknown, filters: IssueFilters) {
    const projectId = parseId(projectInput);
    const scanId = parseId(scanInput);
    try {
      const scan = this.persistence.getScanResource(projectId, scanId);
      if (scan === null) throw new IssueServiceError("not_found");
      if (scan.scan.stage !== "completed") throw new IssueServiceError("scan_not_completed");
      const response = this.persistence.listVisibleIssues(projectId, scanId);
      const statuses = new Set(filters.statuses);
      const severities = new Set(filters.severities);
      const impactTags = new Set(filters.impactTags);
      const items = response.items.filter((issue) =>
        (statuses.size === 0 || statuses.has(issue.status))
        && (severities.size === 0 || severities.has(issue.severity))
        && (impactTags.size === 0 || [...impactTags].every((tag) => issue.impactTags.includes(tag))));
      return issuesResponseSchema.parse({ ...response, filteredCount: items.length, items });
    } catch (error) {
      if (error instanceof IssueServiceError) throw error;
      throw mapStoreFailure(error);
    }
  }

  detail(
    projectInput: unknown,
    scanInput: unknown,
    issueInput: unknown,
    findingInput?: unknown,
  ): IssueDetailResponse {
    const projectId = parseId(projectInput);
    const scanId = parseId(scanInput);
    const issueId = parseId(issueInput);
    const findingId = findingInput === undefined ? undefined : parseId(findingInput);
    try {
      const scan = this.persistence.getScanResource(projectId, scanId);
      if (scan === null) throw new IssueServiceError("not_found");
      if (scan.scan.stage !== "completed") throw new IssueServiceError("scan_not_completed");
      const data = this.persistence.getVisibleIssue(projectId, scanId, issueId);
      if (data === null || data.findings.length === 0) throw new IssueServiceError("not_found");
      const index = findingId === undefined
        ? 0
        : data.findings.findIndex(({ id }) => id === findingId);
      if (index < 0) throw new IssueServiceError("not_found");
      const selectedFinding = data.findings[index]!;
      return issueDetailResponseSchema.parse({
        scanStage: "completed",
        projectId,
        scanId,
        commitSha: data.commitSha,
        issue: data.issue,
        triage: data.triage,
        selectedFinding: { ...selectedFinding, trace: selectedFinding.trace ?? [] },
        navigation: {
          position: index + 1,
          count: data.findings.length,
          previousFindingId: data.findings[index - 1]?.id ?? null,
          nextFindingId: data.findings[index + 1]?.id ?? null,
        },
      });
    } catch (error) {
      if (error instanceof IssueServiceError) throw error;
      throw mapStoreFailure(error);
    }
  }
}
