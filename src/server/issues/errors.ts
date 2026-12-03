export type IssueServiceErrorCode =
  | "invalid_request"
  | "not_found"
  | "scan_not_completed"
  | "source_unavailable"
  | "unavailable";

const MESSAGES: Readonly<Record<IssueServiceErrorCode, string>> = {
  invalid_request: "Issue request is invalid.",
  not_found: "The requested issue or finding was not found.",
  scan_not_completed: "Issues are available only for completed scans.",
  source_unavailable: "Source at the scanned commit is unavailable.",
  unavailable: "Issue service is unavailable.",
};

export class IssueServiceError extends Error {
  constructor(readonly code: IssueServiceErrorCode) {
    super(MESSAGES[code]);
    this.name = "IssueServiceError";
    this.stack = `${this.name}: ${this.message}`;
  }
}
