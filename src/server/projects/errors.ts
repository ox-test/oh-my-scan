export type ProjectServiceErrorCode = "conflict" | "invalid_request" | "invalid_state" | "not_found" | "unavailable";

const MESSAGES: Readonly<Record<ProjectServiceErrorCode, string>> = {
  conflict: "A project for this repository already exists.",
  invalid_request: "Project request was rejected.",
  invalid_state: "Only failed project onboarding can be retried.",
  not_found: "Project was not found.",
  unavailable: "Project service is unavailable.",
};

/** Context-free by design: database details and repository input never escape. */
export class ProjectServiceError extends Error {
  constructor(readonly code: ProjectServiceErrorCode) {
    super(MESSAGES[code]);
    this.name = "ProjectServiceError";
    this.stack = `${this.name}: ${this.message}`;
  }
}
