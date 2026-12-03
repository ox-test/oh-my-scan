export class DatabaseSchemaError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DatabaseSchemaError";
  }
}

export type StateRepositoryErrorCode =
  | "closed"
  | "conflict"
  | "invalid_state"
  | "not_found"
  | "ownership"
  | "unavailable"
  | "validation";

export class StateRepositoryError extends Error {
  constructor(
    readonly code: StateRepositoryErrorCode,
    message: string,
  ) {
    super(message);
    this.name = "StateRepositoryError";
  }
}

export type ScanEvidenceErrorCode =
  | "finding_limit"
  | "invalid_shape"
  | "invalid_hash"
  | "metadata_conflict"
  | "location_conflict"
  | "immutable_metadata";

const SCAN_EVIDENCE_MESSAGES: Readonly<Record<ScanEvidenceErrorCode, string>> = {
  finding_limit: "Finding limit exceeded.",
  invalid_shape: "Normalized finding evidence is invalid.",
  invalid_hash: "Finding SARIF hash is invalid.",
  metadata_conflict: "Issue findings disagree on metadata.",
  location_conflict: "Duplicate finding evidence disagrees on locations.",
  immutable_metadata: "Published issue metadata is immutable.",
};

/** Hostile scanner evidence was rejected before publication. */
export class ScanEvidenceError extends Error {
  constructor(readonly code: ScanEvidenceErrorCode) {
    super(SCAN_EVIDENCE_MESSAGES[code]);
    this.name = "ScanEvidenceError";
    this.stack = `${this.name}: ${this.message}`;
  }
}
