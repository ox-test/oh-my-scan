export type ProcessRunErrorCode =
  | "aborted"
  | "invalid_request"
  | "output_limit"
  | "terminated"
  | "timed_out"
  | "unavailable";

const PROCESS_ERROR_MESSAGES: Readonly<Record<ProcessRunErrorCode, string>> = {
  aborted: "Process execution was aborted.",
  invalid_request: "Process request was rejected.",
  output_limit: "Process output exceeded the configured limit.",
  terminated: "Process terminated without a normal exit code.",
  timed_out: "Process execution timed out.",
  unavailable: "Process could not be started.",
};

/** A deliberately context-free error safe to map at higher boundaries. */
export class ProcessRunError extends Error {
  constructor(readonly code: ProcessRunErrorCode) {
    super(PROCESS_ERROR_MESSAGES[code]);
    this.name = "ProcessRunError";
    this.stack = `${this.name}: ${this.message}`;
  }
}
