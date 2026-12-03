export type CodexAnalysisErrorCode =
  | "aborted"
  | "analysis_failed"
  | "invalid_request"
  | "unavailable"
  | "unsupported_protocol";

const MESSAGES: Readonly<Record<CodexAnalysisErrorCode, string>> = {
  aborted: "Analysis operation was aborted.",
  analysis_failed: "Analysis could not produce a valid result.",
  invalid_request: "Analysis input was rejected.",
  unavailable: "Analysis service could not be started.",
  unsupported_protocol: "Analysis service protocol is not supported.",
};

/** Context-free by design: prompts, output, credentials, and paths never escape. */
export class CodexAnalysisError extends Error {
  constructor(readonly code: CodexAnalysisErrorCode) {
    super(MESSAGES[code]);
    this.name = "CodexAnalysisError";
    this.stack = `${this.name}: ${this.message}`;
  }
}

/** Internal terminal cleanup signal; it intentionally exposes the same sanitized public error. */
export class CodexCleanupError extends CodexAnalysisError {
  constructor() {
    super("analysis_failed");
  }
}
