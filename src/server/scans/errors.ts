export type ScanServiceErrorCode =
  | "invalid_request"
  | "invalid_state"
  | "not_found"
  | "unavailable";

const MESSAGES: Readonly<Record<ScanServiceErrorCode, string>> = {
  invalid_request: "Scan request is invalid.",
  invalid_state: "Project is not ready to be scanned.",
  not_found: "Project or scan was not found.",
  unavailable: "Scan service is unavailable.",
};

export class ScanServiceError extends Error {
  constructor(readonly code: ScanServiceErrorCode) {
    super(MESSAGES[code]);
    this.name = "ScanServiceError";
    this.stack = `${this.name}: ${this.message}`;
  }
}
