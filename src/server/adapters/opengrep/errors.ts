export type OpenGrepScannerErrorCode =
  | "aborted"
  | "invalid_checkout"
  | "invalid_ruleset"
  | "invalid_sarif"
  | "ruleset_test_failed"
  | "scan_failed"
  | "unavailable"
  | "unsupported_version";

const MESSAGES: Readonly<Record<OpenGrepScannerErrorCode, string>> = {
  aborted: "Scanner operation was aborted.",
  invalid_checkout: "Scanner checkout was rejected.",
  invalid_ruleset: "Scanner ruleset was rejected.",
  invalid_sarif: "Scanner output was rejected.",
  ruleset_test_failed: "Scanner ruleset tests failed.",
  scan_failed: "Scanner execution failed.",
  unavailable: "Scanner could not be started.",
  unsupported_version: "Scanner version is not supported.",
};

/** Context-free by design: paths, source, tool output, and credentials never escape. */
export class OpenGrepScannerError extends Error {
  constructor(readonly code: OpenGrepScannerErrorCode) {
    super(MESSAGES[code]);
    this.name = "OpenGrepScannerError";
    this.stack = `${this.name}: ${this.message}`;
  }
}
