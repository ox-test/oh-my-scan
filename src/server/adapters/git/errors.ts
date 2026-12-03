export type RepositorySourceErrorCode =
  | "aborted"
  | "cleanup_failed"
  | "invalid_commit"
  | "invalid_repository"
  | "invalid_source"
  | "invalid_tree"
  | "repository_limit"
  | "source_limit"
  | "unavailable";

const MESSAGES: Readonly<Record<RepositorySourceErrorCode, string>> = {
  aborted: "Repository operation was aborted.",
  cleanup_failed: "Temporary repository cleanup failed.",
  invalid_commit: "Repository commit could not be verified.",
  invalid_repository: "Repository URL was rejected.",
  invalid_source: "Repository source could not be read safely.",
  invalid_tree: "Repository tree was rejected.",
  repository_limit: "Repository exceeds the configured limit.",
  source_limit: "Repository source exceeds the configured limit.",
  unavailable: "Repository could not be accessed.",
};

/** Context-free by design: paths, URLs, Git output, and source never escape. */
export class RepositorySourceError extends Error {
  constructor(readonly code: RepositorySourceErrorCode) {
    super(MESSAGES[code]);
    this.name = "RepositorySourceError";
    this.stack = `${this.name}: ${this.message}`;
  }
}
