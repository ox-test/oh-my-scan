import { canonicalizeJson } from "../normalization.js";
import {
  findingSourceResponseSchema,
  type FindingSourceResponse,
} from "../../shared/api-contracts.js";
import { entityIdSchema } from "../../shared/domain.js";
import { RepositorySourceError } from "../adapters/git/errors.js";
import type { PersistencePort, RepositorySourcePort, SourceCheckout } from "../ports.js";
import { StateRepositoryError } from "../store/errors.js";
import { IssueServiceError } from "./errors.js";
import { IssueService } from "./issue-service.js";

export type SourceServicePersistence = Pick<
  PersistencePort,
  "getScanResource" | "getVisibleIssue" | "getVisibleFindingSourceData" | "listVisibleIssues"
>;

const parseId = (value: unknown): number => {
  const parsed = entityIdSchema.safeParse(value);
  if (!parsed.success) throw new IssueServiceError("invalid_request");
  return parsed.data;
};

export class FindingSourceService {
  private readonly issues: IssueService;

  constructor(
    private readonly persistence: SourceServicePersistence,
    private readonly source: RepositorySourcePort,
  ) {
    this.issues = new IssueService(persistence);
  }

  async load(
    projectInput: unknown,
    scanInput: unknown,
    issueInput: unknown,
    findingInput: unknown,
    signal?: AbortSignal,
  ): Promise<FindingSourceResponse> {
    const projectId = parseId(projectInput);
    const scanId = parseId(scanInput);
    const issueId = parseId(issueInput);
    const findingId = parseId(findingInput);
    this.issues.detail(projectId, scanId, issueId, findingId);
    let data;
    try {
      data = this.persistence.getVisibleFindingSourceData(projectId, scanId, issueId, findingId);
    } catch (error) {
      if (error instanceof StateRepositoryError && error.code === "invalid_state") {
        throw new IssueServiceError("scan_not_completed");
      }
      throw new IssueServiceError("source_unavailable");
    }
    if (data === null) throw new IssueServiceError("not_found");

    let checkout: SourceCheckout | undefined;
    let primaryFailure: unknown;
    let response: FindingSourceResponse | undefined;
    try {
      checkout = await this.source.materializeCommit(
        data.repositoryUrl,
        data.commitSha,
        { kind: "scan_source", scanId },
        signal,
      );
      const excerpts = await this.source.loadFindingSourceExcerpts(checkout, data.evidence, signal);
      const orderedLocations = [
        { kind: "primary" as const, location: data.evidence.primaryLocation },
        ...(data.evidence.trace ?? []).map((step) => ({ kind: step.kind, location: step.location })),
      ];
      const expectedKeys = new Set(orderedLocations.map(({ location }) => canonicalizeJson(location)));
      const excerptByLocation = new Map<string, (typeof excerpts)[number]>();
      for (const excerpt of excerpts) {
        const key = canonicalizeJson(excerpt.location);
        if (!expectedKeys.has(key) || excerptByLocation.has(key)) throw new RepositorySourceError("invalid_source");
        excerptByLocation.set(key, excerpt);
      }
      if (excerptByLocation.size !== expectedKeys.size) throw new RepositorySourceError("invalid_source");
      const items = orderedLocations.map(({ kind, location }) => {
        const key = canonicalizeJson(location);
        const excerpt = excerptByLocation.get(key);
        if (excerpt === undefined) throw new RepositorySourceError("invalid_source");
        return { kind, excerpt };
      });
      response = findingSourceResponseSchema.parse({
        scanStage: "completed",
        projectId,
        scanId,
        issueId,
        findingId,
        commitSha: data.commitSha,
        excerpts: items,
      });
    } catch (error) {
      primaryFailure = error;
    }

    if (checkout !== undefined) {
      try {
        await checkout.cleanup();
      } catch (error) {
        primaryFailure ??= error;
      }
    }
    if (primaryFailure !== undefined || response === undefined) {
      throw new IssueServiceError("source_unavailable");
    }
    return response;
  }
}
