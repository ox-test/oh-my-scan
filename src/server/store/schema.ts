import { createHash } from "node:crypto";
import {
  chmodSync,
  closeSync,
  existsSync,
  fchmodSync,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  statSync,
} from "node:fs";
import { dirname, resolve } from "node:path";
import { DatabaseSync, type SQLOutputValue } from "node:sqlite";
import { canonicalSarifHash, canonicalizeJson } from "../normalization.js";
import { DatabaseSchemaError } from "./errors.js";

export const SCHEMA_VERSION = 2;
export const DEFAULT_BUSY_TIMEOUT_MS = 5_000;

const LEGACY_SCHEMA_VERSION = 1;
export const LEGACY_SCHEMA_FINGERPRINT = "06792148b2e2b09b0208c62f9f499ab055b80e50cbb44ada461f7612a0e5f591";

const PROJECT_STAGES = "'queued', 'downloading', 'identifying_security_model', 'saving', 'completed', 'failed'";
const SCAN_STAGES = "'queued', 'downloading', 'scanning', 'uploading_findings', 'importing_project_data', 'triaging', 'saving_triage_results', 'remediating', 'saving', 'completed', 'failed'";
const SHA_CHECK = "length(commit_sha) = 40 AND commit_sha NOT GLOB '*[^0-9a-f]*'";
const TIMESTAMP_CHECK = "COALESCE((length(created_at) BETWEEN 20 AND 40 AND datetime(created_at) IS NOT NULL), 0)";
const NONEMPTY_ERROR_CHECK = "length(trim(error)) BETWEEN 1 AND 20000";
const SECURITY_MODEL_CHECK = `
  COALESCE((
  json_valid(security_model) = 1
  AND json_type(security_model) = 'object'
  AND json_type(security_model, '$.domains') = 'array'
  AND json_array_length(security_model, '$.domains') > 0
  AND json_type(security_model, '$.applicableCwes') = 'array'
  AND json_array_length(security_model, '$.applicableCwes') > 0
  AND json_type(security_model, '$.severityTaxonomy') = 'object'
  AND json_type(security_model, '$.assessmentRules') = 'array'
  AND json_array_length(security_model, '$.assessmentRules') > 0
  AND json_type(security_model, '$.severityTaxonomy.critical') = 'text'
  AND length(trim(json_extract(security_model, '$.severityTaxonomy.critical'))) > 0
  AND json_type(security_model, '$.severityTaxonomy.high') = 'text'
  AND length(trim(json_extract(security_model, '$.severityTaxonomy.high'))) > 0
  AND json_type(security_model, '$.severityTaxonomy.medium') = 'text'
  AND length(trim(json_extract(security_model, '$.severityTaxonomy.medium'))) > 0
  AND json_type(security_model, '$.severityTaxonomy.low') = 'text'
  AND length(trim(json_extract(security_model, '$.severityTaxonomy.low'))) > 0
  AND json_type(security_model, '$.severityTaxonomy.info') = 'text'
  AND length(trim(json_extract(security_model, '$.severityTaxonomy.info'))) > 0
  ), 0)
`;

const PROJECTS_TRANSITION_TRIGGER_SQL = `CREATE TRIGGER projects_transition_guard
BEFORE UPDATE ON projects
WHEN
  OLD.id <> NEW.id
  OR OLD.name <> NEW.name
  OR OLD.repository_url <> NEW.repository_url
  OR OLD.created_at <> NEW.created_at
  OR (
    OLD.security_model IS NOT NULL
    AND NEW.security_model IS NOT OLD.security_model
    AND NOT (OLD.stage = 'failed' AND NEW.stage = 'queued' AND NEW.security_model IS NULL)
  )
  OR OLD.stage = 'completed'
  OR NOT (
    (OLD.stage = 'queued' AND NEW.stage IN ('downloading', 'failed'))
    OR (OLD.stage = 'downloading' AND NEW.stage IN ('identifying_security_model', 'failed'))
    OR (OLD.stage = 'identifying_security_model' AND NEW.stage IN ('saving', 'failed'))
    OR (OLD.stage = 'saving' AND NEW.stage IN ('completed', 'failed'))
    OR (OLD.stage = 'failed' AND NEW.stage = 'queued' AND NEW.security_model IS NULL AND NEW.error IS NULL)
  )
BEGIN
  SELECT RAISE(ABORT, 'invalid project transition');
END;`;

export const LEGACY_PROJECTS_TRANSITION_TRIGGER_SQL = `CREATE TRIGGER projects_transition_guard
BEFORE UPDATE ON projects
WHEN
  OLD.id <> NEW.id
  OR OLD.name <> NEW.name
  OR OLD.repository_url <> NEW.repository_url
  OR OLD.created_at <> NEW.created_at
  OR (OLD.security_model IS NOT NULL AND NEW.security_model IS NOT OLD.security_model)
  OR OLD.stage IN ('completed', 'failed')
  OR NOT (
    (OLD.stage = 'queued' AND NEW.stage IN ('downloading', 'failed'))
    OR (OLD.stage = 'downloading' AND NEW.stage IN ('identifying_security_model', 'failed'))
    OR (OLD.stage = 'identifying_security_model' AND NEW.stage IN ('saving', 'failed'))
    OR (OLD.stage = 'saving' AND NEW.stage IN ('completed', 'failed'))
  )
BEGIN
  SELECT RAISE(ABORT, 'invalid project transition');
END;`;

export const SCHEMA_SQL = `
CREATE TABLE projects (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL CHECK(length(trim(name)) BETWEEN 1 AND 200),
  repository_url TEXT NOT NULL UNIQUE CHECK(
    substr(repository_url, 1, 19) = 'https://github.com/'
    AND repository_url = lower(repository_url)
    AND length(repository_url) BETWEEN 22 AND 159
    AND instr(substr(repository_url, 20), '/') BETWEEN 2 AND 40
    AND instr(substr(substr(repository_url, 20), instr(substr(repository_url, 20), '/') + 1), '/') = 0
    AND substr(substr(repository_url, 20), 1, instr(substr(repository_url, 20), '/') - 1) NOT GLOB '*[^a-z0-9-]*'
    AND substr(substr(repository_url, 20), 1, 1) GLOB '[a-z0-9]'
    AND substr(substr(repository_url, 20), instr(substr(repository_url, 20), '/') - 1, 1) GLOB '[a-z0-9]'
    AND length(substr(substr(repository_url, 20), 1, instr(substr(repository_url, 20), '/') - 1)) BETWEEN 1 AND 39
    AND substr(substr(repository_url, 20), instr(substr(repository_url, 20), '/') + 1) NOT GLOB '*[^a-z0-9._-]*'
    AND substr(substr(repository_url, 20), instr(substr(repository_url, 20), '/') + 1) NOT GLOB '*.git'
    AND substr(substr(substr(repository_url, 20), instr(substr(repository_url, 20), '/') + 1), 1, 1) GLOB '[a-z0-9]'
    AND length(substr(substr(repository_url, 20), instr(substr(repository_url, 20), '/') + 1)) BETWEEN 1 AND 100
  ),
  stage TEXT NOT NULL CHECK(stage IN (${PROJECT_STAGES})),
  security_model TEXT,
  error TEXT,
  created_at TEXT NOT NULL CHECK(${TIMESTAMP_CHECK}),
  CHECK(COALESCE((
    (stage IN ('queued', 'downloading', 'identifying_security_model') AND security_model IS NULL AND error IS NULL)
    OR (stage IN ('saving', 'completed') AND security_model IS NOT NULL AND (${SECURITY_MODEL_CHECK}) AND error IS NULL)
    OR (stage = 'failed' AND (security_model IS NULL OR (${SECURITY_MODEL_CHECK})) AND error IS NOT NULL AND ${NONEMPTY_ERROR_CHECK})
  ), 0))
) STRICT;

CREATE TABLE scans (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
  commit_sha TEXT,
  stage TEXT NOT NULL CHECK(stage IN (${SCAN_STAGES})),
  error TEXT,
  created_at TEXT NOT NULL CHECK(${TIMESTAMP_CHECK}),
  UNIQUE(id, project_id),
  CHECK(COALESCE((commit_sha IS NULL OR (${SHA_CHECK})), 0)),
  CHECK(COALESCE((
    (stage IN ('queued', 'downloading') AND error IS NULL)
    OR (stage IN ('scanning', 'uploading_findings', 'importing_project_data', 'triaging', 'saving_triage_results', 'remediating', 'saving', 'completed') AND commit_sha IS NOT NULL AND error IS NULL)
    OR (stage = 'failed' AND error IS NOT NULL AND ${NONEMPTY_ERROR_CHECK})
  ), 0))
) STRICT;

CREATE TABLE issues (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
  fingerprint TEXT NOT NULL CHECK(length(trim(fingerprint)) BETWEEN 1 AND 1024),
  first_seen_scan_id INTEGER NOT NULL,
  rule_id TEXT NOT NULL CHECK(length(trim(rule_id)) BETWEEN 1 AND 500),
  cwe TEXT NOT NULL CHECK(
    substr(cwe, 1, 4) = 'CWE-'
    AND length(cwe) > 4
    AND substr(cwe, 5) NOT GLOB '*[^0-9]*'
  ),
  title TEXT NOT NULL CHECK(length(trim(title)) BETWEEN 1 AND 500),
  description TEXT NOT NULL CHECK(length(trim(description)) BETWEEN 1 AND 20000),
  created_at TEXT NOT NULL CHECK(${TIMESTAMP_CHECK}),
  UNIQUE(project_id, fingerprint),
  FOREIGN KEY(first_seen_scan_id, project_id) REFERENCES scans(id, project_id) ON UPDATE RESTRICT ON DELETE RESTRICT
) STRICT;

CREATE TABLE findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  issue_id INTEGER NOT NULL REFERENCES issues(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
  sarif_hash TEXT NOT NULL CHECK(length(sarif_hash) = 64 AND sarif_hash NOT GLOB '*[^0-9a-f]*'),
  sarif TEXT NOT NULL CHECK(COALESCE((
    json_valid(sarif) = 1
    AND json_type(sarif) = 'object'
    AND length(CAST(sarif AS BLOB)) <= 1000000
    AND sarif = canonical_json(sarif)
    AND sarif_hash = canonical_sha256(sarif)
  ), 0)),
  created_at TEXT NOT NULL CHECK(${TIMESTAMP_CHECK}),
  UNIQUE(issue_id, sarif_hash)
) STRICT;

CREATE TABLE scan_findings (
  scan_id INTEGER NOT NULL REFERENCES scans(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
  finding_id INTEGER NOT NULL REFERENCES findings(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
  PRIMARY KEY(scan_id, finding_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE triage_results (
  issue_id INTEGER PRIMARY KEY REFERENCES issues(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
  verdict TEXT NOT NULL CHECK(verdict IN ('TP', 'FP', 'Uncertain')),
  severity TEXT CHECK(severity IN ('critical', 'high', 'medium', 'low', 'info')),
  impact_tags TEXT,
  result TEXT NOT NULL CHECK(COALESCE((
    json_valid(result) = 1
    AND json_type(result) = 'object'
    AND json_type(result, '$.reachability') = 'object'
    AND json_type(result, '$.reachability.verdict') = 'text'
    AND json_extract(result, '$.reachability.verdict') = verdict
    AND json_type(result, '$.reachability.confidence') = 'text'
    AND json_extract(result, '$.reachability.confidence') IN ('low', 'medium', 'high')
    AND json_type(result, '$.reachability.rationale') = 'text'
    AND length(trim(json_extract(result, '$.reachability.rationale'))) > 0
    AND json_type(result, '$.reachability.evidence') = 'array'
    AND json_type(result, '$.reachability.relevantCodeLocations') = 'array'
    AND json_type(result, '$.reachability.prerequisites') = 'array'
    AND (
      (verdict = 'FP'
        AND severity IS NULL
        AND impact_tags IS NULL
        AND json_array_length(result, '$.reachability.evidence') > 0
        AND json_type(result, '$.severity') = 'null'
        AND json_type(result, '$.reachability.uncertaintyOrMissingContext') IS NULL)
      OR
      (verdict = 'TP'
        AND severity IS NOT NULL
        AND json_array_length(result, '$.reachability.evidence') > 0
        AND json_valid(impact_tags) = 1
        AND json_type(impact_tags) = 'array'
        AND json_array_length(impact_tags) > 0
        AND json_type(result, '$.severity') = 'object'
        AND json_type(result, '$.severity.level') = 'text'
        AND json_extract(result, '$.severity.level') = severity
        AND json_type(result, '$.severity.confidence') = 'text'
        AND json_extract(result, '$.severity.confidence') IN ('low', 'medium', 'high')
        AND json_type(result, '$.severity.rationale') = 'text'
        AND length(trim(json_extract(result, '$.severity.rationale'))) > 0
        AND json_type(result, '$.severity.impact') = 'text'
        AND length(trim(json_extract(result, '$.severity.impact'))) > 0
        AND json_type(result, '$.severity.impactTags') = 'array'
        AND json_array_length(result, '$.severity.impactTags') > 0
        AND json(impact_tags) = json(json_extract(result, '$.severity.impactTags'))
        AND json_type(result, '$.reachability.uncertaintyOrMissingContext') IS NULL)
      OR
      (verdict = 'Uncertain'
        AND severity IS NOT NULL
        AND json_valid(impact_tags) = 1
        AND json_type(impact_tags) = 'array'
        AND json_array_length(impact_tags) > 0
        AND json_type(result, '$.severity') = 'object'
        AND json_type(result, '$.severity.level') = 'text'
        AND json_extract(result, '$.severity.level') = severity
        AND json_type(result, '$.severity.confidence') = 'text'
        AND json_extract(result, '$.severity.confidence') IN ('low', 'medium', 'high')
        AND json_type(result, '$.severity.rationale') = 'text'
        AND length(trim(json_extract(result, '$.severity.rationale'))) > 0
        AND json_type(result, '$.severity.impact') = 'text'
        AND length(trim(json_extract(result, '$.severity.impact'))) > 0
        AND json_type(result, '$.severity.impactTags') = 'array'
        AND json_array_length(result, '$.severity.impactTags') > 0
        AND json(impact_tags) = json(json_extract(result, '$.severity.impactTags'))
        AND json_type(result, '$.reachability.uncertaintyOrMissingContext') = 'text'
        AND length(trim(json_extract(result, '$.reachability.uncertaintyOrMissingContext'))) > 0)
    )
  ), 0))
) STRICT;

CREATE TABLE remediation_results (
  finding_id INTEGER PRIMARY KEY REFERENCES findings(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
  outcome TEXT NOT NULL CHECK(outcome IN ('generated', 'uncertain', 'manual_required')),
  result TEXT NOT NULL CHECK(COALESCE((
    json_valid(result) = 1
    AND json_type(result) = 'object'
    AND json_type(result, '$.outcome') = 'text'
    AND json_extract(result, '$.outcome') = outcome
    AND json_type(result, '$.remediationConfidence') = 'text'
    AND json_extract(result, '$.remediationConfidence') IN ('low', 'medium', 'high')
    AND json_type(result, '$.remediationExplanation') = 'text'
    AND length(trim(json_extract(result, '$.remediationExplanation'))) > 0
    AND json_type(result, '$.limitations') = 'array'
    AND (
      (outcome = 'generated'
        AND json_type(result, '$.proposedDiff') = 'text'
        AND length(json_extract(result, '$.proposedDiff')) > 0
        AND json_type(result, '$.whatChanged') = 'text'
        AND length(trim(json_extract(result, '$.whatChanged'))) > 0
        AND json_type(result, '$.howThisAddressesIssue') = 'text'
        AND length(trim(json_extract(result, '$.howThisAddressesIssue'))) > 0
        AND json_type(result, '$.validationRecommendations') = 'array'
        AND json_array_length(result, '$.validationRecommendations') > 0
        AND json_type(result, '$.uncertaintyOrMissingContext') IS NULL
        AND json_type(result, '$.whyNotGenerated') IS NULL)
      OR
      (outcome = 'uncertain'
        AND json_type(result, '$.proposedDiff') = 'text'
        AND length(json_extract(result, '$.proposedDiff')) > 0
        AND json_type(result, '$.whatChanged') = 'text'
        AND length(trim(json_extract(result, '$.whatChanged'))) > 0
        AND json_type(result, '$.howThisAddressesIssue') = 'text'
        AND length(trim(json_extract(result, '$.howThisAddressesIssue'))) > 0
        AND json_type(result, '$.validationRecommendations') = 'array'
        AND json_array_length(result, '$.validationRecommendations') > 0
        AND json_type(result, '$.uncertaintyOrMissingContext') = 'text'
        AND length(trim(json_extract(result, '$.uncertaintyOrMissingContext'))) > 0
        AND json_type(result, '$.whyNotGenerated') IS NULL)
      OR
      (outcome = 'manual_required'
        AND json_type(result, '$.proposedDiff') IS NULL
        AND json_type(result, '$.whatChanged') IS NULL
        AND json_type(result, '$.howThisAddressesIssue') IS NULL
        AND json_type(result, '$.validationRecommendations') IS NULL
        AND json_type(result, '$.uncertaintyOrMissingContext') IS NULL
        AND json_type(result, '$.whyNotGenerated') = 'text'
        AND length(trim(json_extract(result, '$.whyNotGenerated'))) > 0)
    )
  ), 0))
) STRICT;

CREATE TRIGGER scans_project_completed_insert
BEFORE INSERT ON scans
WHEN (SELECT stage FROM projects WHERE id = NEW.project_id) IS NOT 'completed'
BEGIN
  SELECT RAISE(ABORT, 'scan project must be completed');
END;

${PROJECTS_TRANSITION_TRIGGER_SQL}

CREATE TRIGGER scans_transition_guard
BEFORE UPDATE ON scans
WHEN
  OLD.id <> NEW.id
  OR OLD.project_id <> NEW.project_id
  OR OLD.created_at <> NEW.created_at
  OR (OLD.commit_sha IS NOT NULL AND NEW.commit_sha IS NOT OLD.commit_sha)
  OR OLD.stage IN ('completed', 'failed')
  OR NOT (
    (OLD.stage = 'queued' AND NEW.stage IN ('downloading', 'failed'))
    OR (OLD.stage = 'downloading' AND NEW.stage IN ('scanning', 'failed'))
    OR (OLD.stage = 'scanning' AND NEW.stage IN ('uploading_findings', 'failed'))
    OR (OLD.stage = 'uploading_findings' AND NEW.stage IN ('importing_project_data', 'failed'))
    OR (OLD.stage = 'importing_project_data' AND NEW.stage IN ('triaging', 'failed'))
    OR (OLD.stage = 'triaging' AND NEW.stage IN ('saving_triage_results', 'failed'))
    OR (OLD.stage = 'saving_triage_results' AND NEW.stage IN ('remediating', 'failed'))
    OR (OLD.stage = 'remediating' AND NEW.stage IN ('saving', 'failed'))
    OR (OLD.stage = 'saving' AND NEW.stage IN ('completed', 'failed'))
  )
BEGIN
  SELECT RAISE(ABORT, 'invalid scan transition');
END;

CREATE TRIGGER issues_insert_guard
BEFORE INSERT ON issues
WHEN (SELECT stage FROM scans WHERE id = NEW.first_seen_scan_id) IS NOT 'saving'
BEGIN
  SELECT RAISE(ABORT, 'first-seen issue requires a saving scan');
END;

CREATE TRIGGER issues_immutable
BEFORE UPDATE ON issues
BEGIN
  SELECT RAISE(ABORT, 'issues are immutable');
END;

CREATE TRIGGER projects_delete_guard
BEFORE DELETE ON projects
BEGIN
  SELECT RAISE(ABORT, 'projects cannot be deleted');
END;

CREATE TRIGGER scans_delete_guard
BEFORE DELETE ON scans
BEGIN
  SELECT RAISE(ABORT, 'scans cannot be deleted');
END;

CREATE TRIGGER issues_delete_guard
BEFORE DELETE ON issues
BEGIN
  SELECT RAISE(ABORT, 'issues cannot be deleted');
END;

CREATE TRIGGER findings_immutable
BEFORE UPDATE ON findings
BEGIN
  SELECT RAISE(ABORT, 'findings are immutable');
END;

CREATE TRIGGER findings_delete_guard
BEFORE DELETE ON findings
BEGIN
  SELECT RAISE(ABORT, 'findings cannot be deleted');
END;

CREATE TRIGGER scan_findings_insert_guard
BEFORE INSERT ON scan_findings
WHEN
  (SELECT stage FROM scans WHERE id = NEW.scan_id) IS NOT 'saving'
  OR (
    SELECT scans.project_id
    FROM scans
    WHERE scans.id = NEW.scan_id
  ) IS NOT (
    SELECT issues.project_id
    FROM findings
    JOIN issues ON issues.id = findings.issue_id
    WHERE findings.id = NEW.finding_id
  )
BEGIN
  SELECT RAISE(ABORT, 'scan/finding ownership or stage mismatch');
END;

CREATE TRIGGER scan_findings_immutable
BEFORE UPDATE ON scan_findings
BEGIN
  SELECT RAISE(ABORT, 'scan findings are immutable');
END;

CREATE TRIGGER scan_findings_delete_guard
BEFORE DELETE ON scan_findings
BEGIN
  SELECT RAISE(ABORT, 'scan findings cannot be deleted');
END;

CREATE TRIGGER triage_results_insert_guard
BEFORE INSERT ON triage_results
WHEN (
  SELECT scans.stage
  FROM issues
  JOIN scans ON scans.id = issues.first_seen_scan_id
  WHERE issues.id = NEW.issue_id
) IS NOT 'saving'
BEGIN
  SELECT RAISE(ABORT, 'triage is allowed only during first-seen scan publication');
END;

CREATE TRIGGER triage_results_immutable
BEFORE UPDATE ON triage_results
BEGIN
  SELECT RAISE(ABORT, 'triage results are immutable');
END;

CREATE TRIGGER triage_results_delete_guard
BEFORE DELETE ON triage_results
BEGIN
  SELECT RAISE(ABORT, 'triage results cannot be deleted');
END;

CREATE TRIGGER remediation_results_insert_guard
BEFORE INSERT ON remediation_results
WHEN
  (SELECT triage_results.verdict
   FROM findings
   JOIN triage_results ON triage_results.issue_id = findings.issue_id
   WHERE findings.id = NEW.finding_id) IS NOT 'TP'
  OR NOT EXISTS (
    SELECT 1
    FROM scan_findings
    JOIN scans ON scans.id = scan_findings.scan_id
    WHERE scan_findings.finding_id = NEW.finding_id
      AND scans.stage = 'saving'
  )
BEGIN
  SELECT RAISE(ABORT, 'remediation requires TP triage and saving scan registration');
END;

CREATE TRIGGER remediation_results_immutable
BEFORE UPDATE ON remediation_results
BEGIN
  SELECT RAISE(ABORT, 'remediation results are immutable');
END;

CREATE TRIGGER remediation_results_delete_guard
BEFORE DELETE ON remediation_results
BEGIN
  SELECT RAISE(ABORT, 'remediation results cannot be deleted');
END;

CREATE TRIGGER scans_complete_graph_guard
BEFORE UPDATE OF stage ON scans
WHEN NEW.stage = 'completed' AND (
  EXISTS (
    SELECT 1
    FROM issues
    LEFT JOIN findings ON findings.issue_id = issues.id
    WHERE issues.first_seen_scan_id = NEW.id
      AND (
        findings.id IS NULL
        OR NOT EXISTS (
          SELECT 1 FROM scan_findings
          WHERE scan_findings.finding_id = findings.id AND scan_findings.scan_id = NEW.id
        )
      )
  )
  OR EXISTS (
    SELECT 1
    FROM findings
    JOIN issues ON issues.id = findings.issue_id
    WHERE issues.project_id = NEW.project_id
      AND NOT EXISTS (
        SELECT 1 FROM scan_findings
        WHERE scan_findings.finding_id = findings.id
      )
  )
  OR EXISTS (
    SELECT 1 FROM scan_findings
    JOIN findings ON findings.id = scan_findings.finding_id
    LEFT JOIN triage_results ON triage_results.issue_id = findings.issue_id
    WHERE scan_findings.scan_id = NEW.id AND triage_results.issue_id IS NULL
  )
  OR EXISTS (
    SELECT 1 FROM scan_findings
    JOIN findings ON findings.id = scan_findings.finding_id
    JOIN triage_results ON triage_results.issue_id = findings.issue_id
    LEFT JOIN remediation_results ON remediation_results.finding_id = findings.id
    WHERE scan_findings.scan_id = NEW.id
      AND triage_results.verdict = 'TP'
      AND remediation_results.finding_id IS NULL
  )
)
BEGIN
  SELECT RAISE(ABORT, 'completed scan requires complete analysis graph');
END;

CREATE TRIGGER scans_failed_graph_guard
BEFORE UPDATE OF stage ON scans
WHEN NEW.stage = 'failed' AND (
  EXISTS (SELECT 1 FROM scan_findings WHERE scan_id = NEW.id)
  OR EXISTS (SELECT 1 FROM issues WHERE first_seen_scan_id = NEW.id)
)
BEGIN
  SELECT RAISE(ABORT, 'failed scan cannot publish analysis graph');
END;
`;

interface SchemaRow {
  type: string;
  name: string;
  tbl_name: string;
  sql: string | null;
}

function registerFunctions(database: DatabaseSync): void {
  database.function("canonical_json", { deterministic: true }, (value: SQLOutputValue) => {
    if (typeof value !== "string") return null;
    try {
      return canonicalizeJson(JSON.parse(value));
    } catch {
      return null;
    }
  });
  database.function("canonical_sha256", { deterministic: true }, (value: SQLOutputValue) => {
    if (typeof value !== "string") return null;
    try {
      return canonicalSarifHash(JSON.parse(value));
    } catch {
      return null;
    }
  });
}

function schemaRows(database: DatabaseSync): SchemaRow[] {
  return database.prepare(`
    SELECT type, name, tbl_name, sql
    FROM sqlite_schema
    WHERE name NOT LIKE 'sqlite_%'
    ORDER BY type, name, tbl_name
  `).all() as unknown as SchemaRow[];
}

function schemaFingerprint(database: DatabaseSync): string {
  return createHash("sha256").update(canonicalizeJson(schemaRows(database)), "utf8").digest("hex");
}

let cachedExpectedFingerprint: string | undefined;

export function expectedSchemaFingerprint(): string {
  if (cachedExpectedFingerprint !== undefined) return cachedExpectedFingerprint;
  const reference = new DatabaseSync(":memory:", {
    enableForeignKeyConstraints: true,
    enableDoubleQuotedStringLiterals: false,
    defensive: true,
  });
  try {
    registerFunctions(reference);
    reference.exec(SCHEMA_SQL);
    reference.exec(`PRAGMA user_version = ${SCHEMA_VERSION}`);
    cachedExpectedFingerprint = schemaFingerprint(reference);
    return cachedExpectedFingerprint;
  } finally {
    reference.close();
  }
}

function userSchemaObjectCount(database: DatabaseSync): number {
  const row = database.prepare(`
    SELECT count(*) AS count
    FROM sqlite_schema
    WHERE name NOT LIKE 'sqlite_%'
  `).get() as { count: number };
  return row.count;
}

function initializeFreshSchema(database: DatabaseSync): void {
  database.exec("BEGIN IMMEDIATE");
  try {
    database.exec(SCHEMA_SQL);
    database.exec(`PRAGMA user_version = ${SCHEMA_VERSION}`);
    database.exec("COMMIT");
  } catch (error) {
    database.exec("ROLLBACK");
    throw error;
  }
}

function migrateLegacySchema(database: DatabaseSync): void {
  const version = (database.prepare("PRAGMA user_version").get() as { user_version: number }).user_version;
  if (version !== LEGACY_SCHEMA_VERSION) return;
  if (schemaFingerprint(database) !== LEGACY_SCHEMA_FINGERPRINT) {
    throw new DatabaseSchemaError("Database schema does not match the supported legacy schema");
  }
  database.exec("BEGIN IMMEDIATE");
  try {
    const lockedVersion = (database.prepare("PRAGMA user_version").get() as { user_version: number }).user_version;
    if (lockedVersion !== LEGACY_SCHEMA_VERSION || schemaFingerprint(database) !== LEGACY_SCHEMA_FINGERPRINT) {
      throw new DatabaseSchemaError("Database schema changed before migration");
    }
    database.exec("DROP TRIGGER projects_transition_guard");
    database.exec(PROJECTS_TRANSITION_TRIGGER_SQL);
    database.exec(`PRAGMA user_version = ${SCHEMA_VERSION}`);
    if (schemaFingerprint(database) !== expectedSchemaFingerprint()) {
      throw new DatabaseSchemaError("Migrated database schema does not match the application schema");
    }
    const integrity = database.prepare("PRAGMA integrity_check").get() as { integrity_check: string };
    if (integrity.integrity_check !== "ok") {
      throw new DatabaseSchemaError("Database integrity check failed during migration");
    }
    if (database.prepare("PRAGMA foreign_key_check").all().length !== 0) {
      throw new DatabaseSchemaError("Database foreign-key integrity check failed during migration");
    }
    database.exec("COMMIT");
  } catch (error) {
    database.exec("ROLLBACK");
    throw error;
  }
}

function validateSchema(database: DatabaseSync): void {
  const version = (database.prepare("PRAGMA user_version").get() as { user_version: number }).user_version;
  if (version !== SCHEMA_VERSION) {
    throw new DatabaseSchemaError(`Unsupported database schema version: ${version}`);
  }
  if (schemaFingerprint(database) !== expectedSchemaFingerprint()) {
    throw new DatabaseSchemaError("Database schema does not match the application schema");
  }
  const integrity = database.prepare("PRAGMA integrity_check").get() as { integrity_check: string };
  if (integrity.integrity_check !== "ok") {
    throw new DatabaseSchemaError("Database integrity check failed");
  }
  const foreignKeys = database.prepare("PRAGMA foreign_key_check").all();
  if (foreignKeys.length !== 0) {
    throw new DatabaseSchemaError("Database foreign-key integrity check failed");
  }
}

function restrictFilePermissions(databasePath: string, createdDirectory: boolean): void {
  if (process.platform === "win32") return;
  if (createdDirectory) chmodSync(dirname(databasePath), 0o700);
  for (const suffix of ["-wal", "-shm"]) {
    const auxiliary = `${databasePath}${suffix}`;
    if (existsSync(auxiliary)) chmodSync(auxiliary, 0o600);
  }
}

function verifyRuntimePragmas(database: DatabaseSync, busyTimeoutMs: number): void {
  const journalMode = (database.prepare("PRAGMA journal_mode = WAL").get() as { journal_mode: string }).journal_mode;
  if (journalMode.toLowerCase() !== "wal") throw new DatabaseSchemaError("SQLite WAL mode is required");
  database.exec("PRAGMA synchronous = FULL");
  database.exec("PRAGMA foreign_keys = ON");
  database.exec("PRAGMA recursive_triggers = ON");
  database.exec(`PRAGMA busy_timeout = ${busyTimeoutMs}`);
  const foreignKeys = (database.prepare("PRAGMA foreign_keys").get() as { foreign_keys: number }).foreign_keys;
  const timeout = (database.prepare("PRAGMA busy_timeout").get() as { timeout: number }).timeout;
  const synchronous = (database.prepare("PRAGMA synchronous").get() as { synchronous: number }).synchronous;
  const recursiveTriggers = (database.prepare("PRAGMA recursive_triggers").get() as { recursive_triggers: number }).recursive_triggers;
  if (foreignKeys !== 1 || recursiveTriggers !== 1 || timeout !== busyTimeoutMs || synchronous !== 2) {
    throw new DatabaseSchemaError("Required SQLite runtime settings are unavailable");
  }
}

export interface OpenSqliteOptions {
  busyTimeoutMs?: number;
}

/** Low-level store-layer connection. Callers own and must close the result. */
export function openSqliteDatabase(databasePath: string, options: OpenSqliteOptions = {}): DatabaseSync {
  const busyTimeoutMs = options.busyTimeoutMs ?? DEFAULT_BUSY_TIMEOUT_MS;
  if (!Number.isSafeInteger(busyTimeoutMs) || busyTimeoutMs <= 0) {
    throw new RangeError("busyTimeoutMs must be a positive safe integer");
  }
  const resolvedPath = resolve(databasePath);
  const parent = dirname(resolvedPath);
  const createdDirectory = !existsSync(parent);
  try {
    mkdirSync(parent, { recursive: true, mode: 0o700 });
    if (!statSync(parent).isDirectory()) {
      throw new DatabaseSchemaError("Database parent path is not a directory");
    }
    let targetExists = false;
    try {
      const target = lstatSync(resolvedPath);
      targetExists = true;
      if (target.isSymbolicLink() || !target.isFile()) {
        throw new DatabaseSchemaError("Database target must be a regular file");
      }
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    }
    if (process.platform !== "win32") {
      const descriptor = openSync(resolvedPath, targetExists ? "r+" : "wx", 0o600);
      try {
        if (!fstatSync(descriptor).isFile()) throw new DatabaseSchemaError("Database target must be a regular file");
        fchmodSync(descriptor, 0o600);
      } finally {
        closeSync(descriptor);
      }
      if (createdDirectory) chmodSync(parent, 0o700);
    }
  } catch (error) {
    if (error instanceof DatabaseSchemaError) throw error;
    throw new DatabaseSchemaError("Unable to prepare the application database path");
  }

  let database: DatabaseSync;
  try {
    database = new DatabaseSync(resolvedPath, {
      enableForeignKeyConstraints: true,
      enableDoubleQuotedStringLiterals: false,
      allowExtension: false,
      timeout: busyTimeoutMs,
      defensive: true,
    });
  } catch {
    throw new DatabaseSchemaError("Unable to open the application database");
  }
  try {
    registerFunctions(database);
    verifyRuntimePragmas(database, busyTimeoutMs);
    if (userSchemaObjectCount(database) === 0) {
      const emptyVersion = (database.prepare("PRAGMA user_version").get() as { user_version: number }).user_version;
      if (emptyVersion !== 0) {
        throw new DatabaseSchemaError(`Unsupported database schema version: ${emptyVersion}`);
      }
      initializeFreshSchema(database);
    }
    migrateLegacySchema(database);
    validateSchema(database);
    restrictFilePermissions(resolvedPath, createdDirectory);
    return database;
  } catch (error) {
    database.close();
    if (error instanceof DatabaseSchemaError || error instanceof RangeError) throw error;
    throw new DatabaseSchemaError("Unable to initialize the application database");
  }
}
