import { chmod, mkdir, mkdtemp, readFile, rm, stat, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { afterEach, describe, expect, it } from "vitest";
import { canonicalSarifHash, canonicalizeJson } from "../normalization.js";
import { DatabaseSchemaError } from "./errors.js";
import {
  decodeFindingRow,
  decodeIssueRow,
  decodeProjectRow,
  decodeRemediationResultRow,
  decodeScanFindingRow,
  decodeScanRow,
  decodeTriageResultRow,
} from "./row-decoders.js";
import {
  DEFAULT_BUSY_TIMEOUT_MS,
  LEGACY_PROJECTS_TRANSITION_TRIGGER_SQL,
  LEGACY_SCHEMA_FINGERPRINT,
  SCHEMA_VERSION,
  expectedSchemaFingerprint,
  openSqliteDatabase,
} from "./schema.js";

const directories: string[] = [];
const createdAt = "2026-12-01T12:00:00.000Z";
const commitSha = "a".repeat(40);
const model = {
  domains: [{ name: "Runtime", impactTags: ["runtime-integrity"] }],
  applicableCwes: ["CWE-95"],
  severityTaxonomy: {
    critical: "Complete compromise.",
    high: "Substantial impact.",
    medium: "Constrained impact.",
    low: "Limited impact.",
    info: "Hardening.",
  },
  assessmentRules: ["Arbitrary code execution is critical."],
};
const evidence = [{ file: "src/index.ts", line: 4, explanation: "Input reaches eval." }];
const severity = {
  level: "critical",
  confidence: "high",
  rationale: "Runtime compromise.",
  impact: "Runtime integrity compromise.",
  impactTags: ["runtime-integrity"],
};
const tpTriage = {
  reachability: {
    verdict: "TP",
    confidence: "high",
    rationale: "Reachable from the handler.",
    evidence,
    relevantCodeLocations: evidence,
    prerequisites: ["Attacker controls input."],
  },
  severity,
};
const fpTriage = {
  reachability: {
    verdict: "FP",
    confidence: "high",
    rationale: "The matched code is unreachable.",
    evidence,
    relevantCodeLocations: evidence,
    prerequisites: [],
  },
  severity: null,
};
const uncertainTriage = {
  reachability: {
    verdict: "Uncertain",
    confidence: "low",
    rationale: "Runtime registration is unavailable.",
    evidence: [],
    relevantCodeLocations: evidence,
    prerequisites: ["The route is registered."],
    uncertaintyOrMissingContext: "Runtime route registration is needed.",
  },
  severity,
};
const generatedRemediation = {
  outcome: "generated",
  remediationConfidence: "high",
  remediationExplanation: "Replace dynamic evaluation.",
  limitations: [],
  proposedDiff: "--- a/src/index.ts\n+++ b/src/index.ts\n@@ -4 +4 @@\n-eval(input)\n+parse(input)",
  whatChanged: "Removed eval.",
  howThisAddressesIssue: "Input is no longer executed.",
  validationRecommendations: ["Run parser tests."],
};
const uncertainRemediation = {
  ...generatedRemediation,
  outcome: "uncertain",
  uncertaintyOrMissingContext: "Parser behavior is not fully visible.",
};
const manualRemediation = {
  outcome: "manual_required",
  remediationConfidence: "low",
  remediationExplanation: "A grounded patch cannot be produced.",
  limitations: ["Missing parser contract."],
  whyNotGenerated: "No safe replacement is present.",
};

afterEach(async () => {
  await Promise.all(directories.splice(0).map((directory) => rm(directory, { recursive: true, force: true })));
});

async function databasePath(name = "state.sqlite"): Promise<string> {
  const directory = await mkdtemp(join(tmpdir(), "oh-my-scan-schema-"));
  directories.push(directory);
  return join(directory, ".data", name);
}

function insertProject(database: DatabaseSync, suffix: string, stage = "completed"): number {
  const securityModel = stage === "completed" || stage === "saving" ? JSON.stringify(model) : null;
  const result = database.prepare(`
    INSERT INTO projects (name, repository_url, stage, security_model, error, created_at)
    VALUES (?, ?, ?, ?, ?, ?)
  `).run(`Project ${suffix}`, `https://github.com/example/project-${suffix}`, stage, securityModel, stage === "failed" ? "Failed." : null, createdAt);
  return Number(result.lastInsertRowid);
}

function insertScan(database: DatabaseSync, projectId: number, stage = "saving", sha: string | null = commitSha): number {
  const result = database.prepare(`
    INSERT INTO scans (project_id, commit_sha, stage, error, created_at)
    VALUES (?, ?, ?, ?, ?)
  `).run(projectId, sha, stage, stage === "failed" ? "Failed." : null, createdAt);
  return Number(result.lastInsertRowid);
}

function insertIssue(database: DatabaseSync, projectId: number, scanId: number, fingerprint = "stable-fingerprint"): number {
  const result = database.prepare(`
    INSERT INTO issues (project_id, fingerprint, first_seen_scan_id, rule_id, cwe, title, description, created_at)
    VALUES (?, ?, ?, 'javascript.security.eval', 'CWE-95', 'Dynamic evaluation', 'Untrusted input reaches eval.', ?)
  `).run(projectId, fingerprint, scanId, createdAt);
  return Number(result.lastInsertRowid);
}

function insertFinding(database: DatabaseSync, issueId: number, marker = "one"): number {
  const sarif = { version: "2.1.0", runs: [], marker };
  const serialized = canonicalizeJson(sarif);
  const result = database.prepare(`
    INSERT INTO findings (issue_id, sarif_hash, sarif, created_at)
    VALUES (?, ?, ?, ?)
  `).run(issueId, canonicalSarifHash(sarif), serialized, createdAt);
  return Number(result.lastInsertRowid);
}

type Verdict = "TP" | "FP" | "Uncertain";

function insertTriage(database: DatabaseSync, issueId: number, verdict: Verdict): void {
  const value = verdict === "TP" ? tpTriage : verdict === "FP" ? fpTriage : uncertainTriage;
  database.prepare(`
    INSERT INTO triage_results (issue_id, verdict, severity, impact_tags, result)
    VALUES (?, ?, ?, ?, ?)
  `).run(
    issueId,
    verdict,
    verdict === "FP" ? null : "critical",
    verdict === "FP" ? null : JSON.stringify(["runtime-integrity"]),
    JSON.stringify(value),
  );
}

function insertRemediation(database: DatabaseSync, findingId: number, outcome: "generated" | "uncertain" | "manual_required" = "generated"): void {
  const value = outcome === "generated" ? generatedRemediation : outcome === "uncertain" ? uncertainRemediation : manualRemediation;
  database.prepare(`
    INSERT INTO remediation_results (finding_id, outcome, result)
    VALUES (?, ?, ?)
  `).run(findingId, outcome, JSON.stringify(value));
}

function insertGraph(
  database: DatabaseSync,
  verdict: Verdict = "TP",
  marker = "one",
  remediationOutcome: "generated" | "uncertain" | "manual_required" = "generated",
) {
  const projectId = insertProject(database, `${verdict.toLowerCase()}-${marker}`);
  const scanId = insertScan(database, projectId);
  const issueId = insertIssue(database, projectId, scanId, `fingerprint-${marker}`);
  const findingId = insertFinding(database, issueId, marker);
  database.prepare("INSERT INTO scan_findings (scan_id, finding_id) VALUES (?, ?)").run(scanId, findingId);
  insertTriage(database, issueId, verdict);
  if (verdict === "TP") insertRemediation(database, findingId, remediationOutcome);
  return { projectId, scanId, issueId, findingId };
}

describe("SQLite schema creation and startup validation", () => {
  it("creates exactly the normalized schema atomically and reopens it", async () => {
    const path = await databasePath();
    const database = openSqliteDatabase(path);
    expect((database.prepare("PRAGMA user_version").get() as { user_version: number }).user_version).toBe(SCHEMA_VERSION);
    expect((database.prepare("PRAGMA journal_mode").get() as { journal_mode: string }).journal_mode).toBe("wal");
    expect((database.prepare("PRAGMA foreign_keys").get() as { foreign_keys: number }).foreign_keys).toBe(1);
    expect((database.prepare("PRAGMA recursive_triggers").get() as { recursive_triggers: number }).recursive_triggers).toBe(1);
    expect((database.prepare("PRAGMA busy_timeout").get() as { timeout: number }).timeout).toBe(DEFAULT_BUSY_TIMEOUT_MS);
    expect(database.prepare("SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name").all())
      .toEqual([
        { name: "findings" }, { name: "issues" }, { name: "projects" }, { name: "remediation_results" },
        { name: "scan_findings" }, { name: "scans" }, { name: "triage_results" },
      ]);
    expect(expectedSchemaFingerprint()).toMatch(/^[0-9a-f]{64}$/u);
    database.close();
    const reopened = openSqliteDatabase(path);
    expect((reopened.prepare("PRAGMA recursive_triggers").get() as { recursive_triggers: number }).recursive_triggers).toBe(1);
    reopened.close();
  });

  it("migrates only the exact v1 schema in one preserved database", async () => {
    expect(LEGACY_SCHEMA_FINGERPRINT).toBe("06792148b2e2b09b0208c62f9f499ab055b80e50cbb44ada461f7612a0e5f591");
    const path = await databasePath("legacy-v1.sqlite");
    const legacy = openSqliteDatabase(path);
    const projectId = insertProject(legacy, "legacy-retry", "queued");
    legacy.prepare("UPDATE projects SET stage = 'failed', error = 'Analysis returned invalid output.' WHERE id = ?").run(projectId);
    legacy.exec("DROP TRIGGER projects_transition_guard");
    legacy.exec(LEGACY_PROJECTS_TRANSITION_TRIGGER_SQL);
    legacy.exec("PRAGMA user_version = 1");
    legacy.close();

    const migrated = openSqliteDatabase(path);
    expect((migrated.prepare("PRAGMA user_version").get() as { user_version: number }).user_version).toBe(SCHEMA_VERSION);
    expect(migrated.prepare("SELECT id, stage, error FROM projects WHERE id = ?").get(projectId)).toEqual({
      id: projectId,
      stage: "failed",
      error: "Analysis returned invalid output.",
    });
    migrated.prepare("UPDATE projects SET stage = 'queued', security_model = NULL, error = NULL WHERE id = ?").run(projectId);
    expect(migrated.prepare("SELECT stage, security_model, error FROM projects WHERE id = ?").get(projectId)).toEqual({
      stage: "queued",
      security_model: null,
      error: null,
    });
    expect(migrated.prepare("PRAGMA integrity_check").get()).toEqual({ integrity_check: "ok" });
    expect(migrated.prepare("PRAGMA foreign_key_check").all()).toEqual([]);
    migrated.close();
  });

  it("rejects unknown, future, altered, partial, and malformed schemas", async () => {
    const futurePath = await databasePath("future.sqlite");
    const future = openSqliteDatabase(futurePath);
    future.exec(`PRAGMA user_version = ${SCHEMA_VERSION + 1}`);
    future.close();
    expect(() => openSqliteDatabase(futurePath)).toThrow(/Unsupported database schema version/u);

    const emptyFuturePath = await databasePath("empty-future.sqlite");
    await mkdir(join(emptyFuturePath, ".."), { recursive: true });
    const emptyFuture = new DatabaseSync(emptyFuturePath);
    emptyFuture.exec(`PRAGMA user_version = ${SCHEMA_VERSION + 2}`);
    emptyFuture.close();
    expect(() => openSqliteDatabase(emptyFuturePath)).toThrow(/Unsupported database schema version/u);
    const unchangedEmptyFuture = new DatabaseSync(emptyFuturePath);
    expect(unchangedEmptyFuture.prepare("SELECT count(*) AS count FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'").get())
      .toEqual({ count: 0 });
    unchangedEmptyFuture.close();

    const alteredPath = await databasePath("altered.sqlite");
    const altered = openSqliteDatabase(alteredPath);
    altered.exec("CREATE TABLE unexpected (id INTEGER PRIMARY KEY) STRICT");
    altered.close();
    expect(() => openSqliteDatabase(alteredPath)).toThrow(/does not match/u);

    const alteredLegacyPath = await databasePath("altered-legacy.sqlite");
    const alteredLegacy = openSqliteDatabase(alteredLegacyPath);
    alteredLegacy.exec("DROP TRIGGER projects_transition_guard");
    alteredLegacy.exec(LEGACY_PROJECTS_TRANSITION_TRIGGER_SQL);
    alteredLegacy.exec("CREATE TABLE unexpected_legacy (id INTEGER PRIMARY KEY) STRICT");
    alteredLegacy.exec("PRAGMA user_version = 1");
    alteredLegacy.close();
    expect(() => openSqliteDatabase(alteredLegacyPath)).toThrow(/supported legacy schema/u);

    const partialPath = await databasePath("partial.sqlite");
    const partialParent = join(partialPath, "..");
    await mkdir(partialParent, { recursive: true });
    const partial = new DatabaseSync(partialPath);
    partial.exec("CREATE TABLE projects (id INTEGER PRIMARY KEY) STRICT");
    partial.close();
    expect(partialParent).toBeTruthy();
    expect(() => openSqliteDatabase(partialPath)).toThrow(DatabaseSchemaError);

    const malformedPath = await databasePath("malformed.sqlite");
    await mkdir(join(malformedPath, ".."), { recursive: true });
    await writeFile(malformedPath, "not a SQLite database");
    expect(() => openSqliteDatabase(malformedPath)).toThrow();
  });

  it("uses restrictive permissions without changing an existing parent mode", async () => {
    const path = await databasePath("permissions.sqlite");
    const parent = join(path, "..");
    await mkdir(parent, { recursive: true });
    if (process.platform !== "win32") await chmod(parent, 0o751);
    const database = openSqliteDatabase(path);
    if (process.platform !== "win32") {
      expect((await stat(path)).mode & 0o777).toBe(0o600);
      expect((await stat(parent)).mode & 0o777).toBe(0o751);
      for (const suffix of ["-wal", "-shm"]) {
        expect((await stat(`${path}${suffix}`)).mode & 0o777).toBe(0o600);
      }
    }
    database.close();
  });

  it("creates a new application-owned data directory with mode 0700", async () => {
    const root = await mkdtemp(join(tmpdir(), "oh-my-scan-mode-"));
    directories.push(root);
    const path = join(root, "new-data", "state.sqlite");
    openSqliteDatabase(path).close();
    if (process.platform !== "win32") expect((await stat(join(root, "new-data"))).mode & 0o777).toBe(0o700);
  });

  it("rejects directory, symlink, and FIFO targets without mutating them", async () => {
    if (process.platform === "win32") return;
    const root = await mkdtemp(join(tmpdir(), "oh-my-scan-target-"));
    directories.push(root);

    const directoryTarget = join(root, "database-directory");
    await mkdir(directoryTarget, { mode: 0o751 });
    const directoryMode = (await stat(directoryTarget)).mode & 0o777;
    expect(() => openSqliteDatabase(directoryTarget)).toThrow(/regular file/u);
    expect((await stat(directoryTarget)).mode & 0o777).toBe(directoryMode);

    const realTarget = join(root, "real.sqlite");
    const symlinkTarget = join(root, "linked.sqlite");
    await writeFile(realTarget, "do-not-touch", { mode: 0o640 });
    await symlink(realTarget, symlinkTarget);
    const targetMode = (await stat(realTarget)).mode & 0o777;
    expect(() => openSqliteDatabase(symlinkTarget)).toThrow(/regular file/u);
    expect(await readFile(realTarget, "utf8")).toBe("do-not-touch");
    expect((await stat(realTarget)).mode & 0o777).toBe(targetMode);

    const deviceMode = (await stat("/dev/null")).mode & 0o777;
    expect(() => openSqliteDatabase("/dev/null")).toThrow(/regular file/u);
    expect((await stat("/dev/null")).mode & 0o777).toBe(deviceMode);
  });

  it("rejects invalid busy timeouts and enforces the configured lock timeout", async () => {
    const path = await databasePath("locking.sqlite");
    expect(() => openSqliteDatabase(path, { busyTimeoutMs: 0 })).toThrow(RangeError);
    const first = openSqliteDatabase(path, { busyTimeoutMs: 30 });
    const second = openSqliteDatabase(path, { busyTimeoutMs: 30 });
    first.exec("BEGIN IMMEDIATE");
    try {
      expect(() => second.prepare(`
        INSERT INTO projects (name, repository_url, stage, security_model, error, created_at)
        VALUES ('Locked', 'https://github.com/example/locked', 'queued', NULL, NULL, '${createdAt}')
      `).run()).toThrow(/locked/u);
      expect((second.prepare("PRAGMA busy_timeout").get() as { timeout: number }).timeout).toBe(30);
    } finally {
      first.exec("ROLLBACK");
      second.close();
      first.close();
    }
  });
});

describe("SQLite identity, lifecycle, and ownership constraints", () => {
  it("uses global per-table AUTOINCREMENT IDs and exact uniqueness", async () => {
    const database = openSqliteDatabase(await databasePath());
    const firstProject = insertProject(database, "one");
    const secondProject = insertProject(database, "two");
    expect([firstProject, secondProject]).toEqual([1, 2]);
    expect(() => database.prepare(`
      INSERT INTO projects (name, repository_url, stage, security_model, error, created_at)
      VALUES ('Duplicate', 'https://github.com/example/project-one', 'queued', NULL, NULL, ?)
    `).run(createdAt)).toThrow(/UNIQUE/u);
    const scanOne = insertScan(database, firstProject, "queued", null);
    const scanTwo = insertScan(database, firstProject, "queued", null);
    expect([scanOne, scanTwo]).toEqual([1, 2]);
    database.close();
  });

  it("rejects malformed canonical URLs, stages, SHA, errors, and project models", async () => {
    const database = openSqliteDatabase(await databasePath());
    for (const url of ["http://github.com/example/repo", "https://GitHub.com/example/repo", "https://github.com/-bad/repo", "https://github.com/example", "https://github.com/example/repo.git", "https://github.com/example/repo/extra", "https://github.com/example/repo?x=1"]) {
      expect(() => database.prepare(`
        INSERT INTO projects (name, repository_url, stage, security_model, error, created_at)
        VALUES ('Bad', ?, 'queued', NULL, NULL, ?)
      `).run(url, createdAt), url).toThrow();
    }
    expect(() => database.prepare(`
      INSERT INTO projects (name, repository_url, stage, security_model, error, created_at)
      VALUES ('Bad', 'https://github.com/example/bad-stage', 'unknown', NULL, NULL, ?)
    `).run(createdAt)).toThrow();
    expect(() => database.prepare(`
      INSERT INTO projects (name, repository_url, stage, security_model, error, created_at)
      VALUES ('Bad', 'https://github.com/example/no-model', 'completed', NULL, NULL, ?)
    `).run(createdAt)).toThrow();
    expect(() => database.prepare(`
      INSERT INTO projects (name, repository_url, stage, security_model, error, created_at)
      VALUES ('Bad', 'https://github.com/example/empty-model', 'completed', '{}', NULL, ?)
    `).run(createdAt)).toThrow();
    const projectId = insertProject(database, "scan-errors");
    expect(() => insertScan(database, projectId, "scanning", "ABC")).toThrow();
    expect(() => insertScan(database, projectId, "failed", commitSha)).not.toThrow();
    expect(() => database.prepare(`
      INSERT INTO scans (project_id, commit_sha, stage, error, created_at)
      VALUES (?, ?, 'failed', NULL, ?)
    `).run(projectId, commitSha, createdAt)).toThrow();
    database.close();
  });

  it("enforces exact project transitions, failed retry reset, and completed immutability", async () => {
    const database = openSqliteDatabase(await databasePath());
    const projectId = insertProject(database, "lifecycle", "queued");
    expect(() => database.prepare("UPDATE projects SET stage = 'saving', security_model = ? WHERE id = ?").run(JSON.stringify(model), projectId)).toThrow(/transition/u);
    database.prepare("UPDATE projects SET stage = 'downloading' WHERE id = ?").run(projectId);
    database.prepare("UPDATE projects SET stage = 'identifying_security_model' WHERE id = ?").run(projectId);
    database.prepare("UPDATE projects SET stage = 'saving', security_model = ? WHERE id = ?").run(JSON.stringify(model), projectId);
    expect(() => database.prepare("UPDATE projects SET stage = 'completed', security_model = ? WHERE id = ?")
      .run(JSON.stringify({ ...model, applicableCwes: ["CWE-78"] }), projectId)).toThrow(/transition/u);
    database.prepare("UPDATE projects SET stage = 'completed' WHERE id = ?").run(projectId);
    expect(() => database.prepare("UPDATE projects SET name = 'Changed' WHERE id = ?").run(projectId)).toThrow(/transition/u);
    expect(() => database.prepare("DELETE FROM projects WHERE id = ?").run(projectId)).toThrow(/cannot be deleted/u);

    const retryId = insertProject(database, "retry", "queued");
    database.prepare("UPDATE projects SET stage = 'downloading' WHERE id = ?").run(retryId);
    database.prepare("UPDATE projects SET stage = 'identifying_security_model' WHERE id = ?").run(retryId);
    database.prepare("UPDATE projects SET stage = 'saving', security_model = ? WHERE id = ?").run(JSON.stringify(model), retryId);
    database.prepare("UPDATE projects SET stage = 'failed', error = 'Save failed.' WHERE id = ?").run(retryId);
    database.prepare("UPDATE projects SET stage = 'queued', security_model = NULL, error = NULL WHERE id = ?").run(retryId);
    expect(database.prepare("SELECT stage, security_model, error FROM projects WHERE id = ?").get(retryId)).toEqual({
      stage: "queued", security_model: null, error: null,
    });
    expect(() => database.prepare("UPDATE projects SET stage = 'queued' WHERE id = ?").run(retryId)).toThrow(/transition/u);
    database.close();
  });

  it("enforces exact scan transitions, fixed SHA, failure, and terminal immutability", async () => {
    const database = openSqliteDatabase(await databasePath());
    const projectId = insertProject(database, "scan-lifecycle");
    const scanId = insertScan(database, projectId, "queued", null);
    expect(() => database.prepare("UPDATE scans SET stage = 'scanning', commit_sha = ? WHERE id = ?").run(commitSha, scanId)).toThrow(/transition/u);
    database.prepare("UPDATE scans SET stage = 'downloading' WHERE id = ?").run(scanId);
    database.prepare("UPDATE scans SET stage = 'scanning', commit_sha = ? WHERE id = ?").run(commitSha, scanId);
    for (const stage of ["uploading_findings", "importing_project_data", "triaging", "saving_triage_results", "remediating", "saving", "completed"]) {
      database.prepare("UPDATE scans SET stage = ? WHERE id = ?").run(stage, scanId);
    }
    expect(() => database.prepare("UPDATE scans SET commit_sha = ? WHERE id = ?").run("b".repeat(40), scanId)).toThrow(/transition/u);
    expect(() => database.prepare("DELETE FROM scans WHERE id = ?").run(scanId)).toThrow(/cannot be deleted/u);

    const failedId = insertScan(database, projectId, "queued", null);
    database.prepare("UPDATE scans SET stage = 'failed', error = 'Stopped.' WHERE id = ?").run(failedId);
    expect(() => database.prepare("UPDATE scans SET stage = 'queued', error = NULL WHERE id = ?").run(failedId)).toThrow(/transition/u);
    database.close();
  });

  it("permits scans only for completed projects", async () => {
    const database = openSqliteDatabase(await databasePath());
    const queued = insertProject(database, "queued", "queued");
    expect(() => insertScan(database, queued, "queued", null)).toThrow(/project must be completed/u);
    database.close();
  });

  it("enforces same-project first-seen and scan/finding ownership in SQLite", async () => {
    const database = openSqliteDatabase(await databasePath());
    const projectOne = insertProject(database, "ownership-one");
    const projectTwo = insertProject(database, "ownership-two");
    const scanOne = insertScan(database, projectOne);
    const scanTwo = insertScan(database, projectTwo);
    expect(() => insertIssue(database, projectOne, scanTwo)).toThrow(/FOREIGN KEY/u);
    const issueOne = insertIssue(database, projectOne, scanOne);
    const findingOne = insertFinding(database, issueOne);
    expect(() => database.prepare("INSERT INTO scan_findings (scan_id, finding_id) VALUES (?, ?)").run(scanTwo, findingOne)).toThrow(/ownership/u);
    database.prepare("INSERT INTO scan_findings (scan_id, finding_id) VALUES (?, ?)").run(scanOne, findingOne);
    expect(() => database.prepare("INSERT INTO scan_findings (scan_id, finding_id) VALUES (?, ?)").run(scanOne, findingOne)).toThrow(/UNIQUE/u);
    database.close();
  });

  it("enforces issue/finding uniqueness, canonical hashes, valid JSON, and immutability", async () => {
    const database = openSqliteDatabase(await databasePath());
    const projectId = insertProject(database, "identity");
    const scanId = insertScan(database, projectId);
    const issueId = insertIssue(database, projectId, scanId);
    expect(() => insertIssue(database, projectId, scanId)).toThrow(/UNIQUE/u);
    const findingId = insertFinding(database, issueId);
    expect(() => insertFinding(database, issueId)).toThrow(/UNIQUE/u);
    expect(() => database.prepare(`
      INSERT INTO findings (issue_id, sarif_hash, sarif, created_at)
      VALUES (?, ?, ?, ?)
    `).run(issueId, "0".repeat(64), canonicalizeJson({ different: true }), createdAt)).toThrow();
    const canonical = canonicalizeJson({ a: 1, b: 2 });
    expect(() => database.prepare(`
      INSERT INTO findings (issue_id, sarif_hash, sarif, created_at)
      VALUES (?, ?, ?, ?)
    `).run(issueId, canonicalSarifHash({ a: 1, b: 2 }), '{"b":2, "a":1}', createdAt)).toThrow();
    expect(canonical).toBe('{"a":1,"b":2}');
    expect(() => database.prepare(`
      INSERT INTO findings (issue_id, sarif_hash, sarif, created_at)
      VALUES (?, ?, ?, ?)
    `).run(issueId, "g".repeat(64), "not-json", createdAt)).toThrow();
    expect(() => database.prepare("UPDATE issues SET title = 'Changed' WHERE id = ?").run(issueId)).toThrow(/immutable/u);
    expect(() => database.prepare("UPDATE findings SET sarif = '{}' WHERE id = ?").run(findingId)).toThrow(/immutable/u);
    database.close();
  });

  it("prevents INSERT OR REPLACE from bypassing every immutable and terminal row", async () => {
    const database = openSqliteDatabase(await databasePath());
    const terminalProjectId = insertProject(database, "replace-terminal");
    const terminalScanId = insertScan(database, terminalProjectId, "saving");
    database.prepare("UPDATE scans SET stage = 'completed' WHERE id = ?").run(terminalScanId);
    expect(() => database.prepare(`
      INSERT OR REPLACE INTO projects (id, name, repository_url, stage, security_model, error, created_at)
      VALUES (?, 'Project replace-terminal', 'https://github.com/example/project-replace-terminal', 'completed', ?, NULL, ?)
    `).run(terminalProjectId, JSON.stringify(model), createdAt)).toThrow(/cannot be deleted/u);
    expect(() => database.prepare(`
      INSERT OR REPLACE INTO scans (id, project_id, commit_sha, stage, error, created_at)
      VALUES (?, ?, ?, 'completed', NULL, ?)
    `).run(terminalScanId, terminalProjectId, commitSha, createdAt)).toThrow(/cannot be deleted/u);

    const { scanId, issueId, findingId } = insertGraph(database, "TP", "replace-graph");
    const sarif = canonicalizeJson({ version: "2.1.0", runs: [], marker: "replace-graph" });
    expect(() => database.prepare(`
      INSERT OR REPLACE INTO issues
        (id, project_id, fingerprint, first_seen_scan_id, rule_id, cwe, title, description, created_at)
      SELECT id, project_id, fingerprint, first_seen_scan_id, rule_id, cwe, title, description, created_at
      FROM issues WHERE id = ?
    `).run(issueId)).toThrow(/cannot be deleted/u);
    expect(() => database.prepare(`
      INSERT OR REPLACE INTO findings (id, issue_id, sarif_hash, sarif, created_at)
      VALUES (?, ?, ?, ?, ?)
    `).run(findingId, issueId, canonicalSarifHash(JSON.parse(sarif)), sarif, createdAt)).toThrow(/cannot be deleted/u);
    expect(() => database.prepare("INSERT OR REPLACE INTO scan_findings VALUES (?, ?)").run(scanId, findingId)).toThrow(/cannot be deleted/u);
    expect(() => database.prepare(`
      INSERT OR REPLACE INTO triage_results (issue_id, verdict, severity, impact_tags, result)
      VALUES (?, 'TP', 'critical', '["runtime-integrity"]', ?)
    `).run(issueId, JSON.stringify(tpTriage))).toThrow(/cannot be deleted/u);
    expect(() => database.prepare(`
      INSERT OR REPLACE INTO remediation_results (finding_id, outcome, result)
      VALUES (?, 'generated', ?)
    `).run(findingId, JSON.stringify(generatedRemediation))).toThrow(/cannot be deleted/u);
    database.close();
  });
});

describe("SQLite triage, remediation, and publication graph integrity", () => {
  it.each(["TP", "FP", "Uncertain"] as const)("accepts one schema-valid %s triage and rejects indexed disagreement", async (verdict) => {
    const database = openSqliteDatabase(await databasePath());
    const projectId = insertProject(database, `triage-${verdict.toLowerCase()}`);
    const scanId = insertScan(database, projectId);
    const issueId = insertIssue(database, projectId, scanId);
    insertTriage(database, issueId, verdict);
    expect(() => insertTriage(database, issueId, verdict)).toThrow(/UNIQUE/u);
    expect(() => database.prepare("UPDATE triage_results SET verdict = 'FP' WHERE issue_id = ?").run(issueId)).toThrow(/immutable/u);
    database.close();
  });

  it("rejects malformed triage JSON and verdict/severity/tag disagreement", async () => {
    const database = openSqliteDatabase(await databasePath());
    const projectId = insertProject(database, "bad-triage");
    const scanId = insertScan(database, projectId);
    const makeIssue = (suffix: string) => insertIssue(database, projectId, scanId, `bad-${suffix}`);
    expect(() => database.prepare(`INSERT INTO triage_results VALUES (?, 'TP', 'critical', '["runtime-integrity"]', 'not-json')`).run(makeIssue("json"))).toThrow();
    expect(() => database.prepare(`INSERT INTO triage_results VALUES (?, 'FP', NULL, NULL, ?)`).run(makeIssue("verdict"), JSON.stringify(tpTriage))).toThrow();
    expect(() => database.prepare(`INSERT INTO triage_results VALUES (?, 'TP', 'low', '["runtime-integrity"]', ?)`).run(makeIssue("severity"), JSON.stringify(tpTriage))).toThrow();
    expect(() => database.prepare(`INSERT INTO triage_results VALUES (?, 'TP', 'critical', '["wrong"]', ?)`).run(makeIssue("tags"), JSON.stringify(tpTriage))).toThrow();
    expect(() => database.prepare(`INSERT INTO triage_results VALUES (?, 'FP', 'low', '[]', ?)`).run(makeIssue("fp"), JSON.stringify(fpTriage))).toThrow();
    database.close();
  });

  it("rejects NULL-producing missing paths in every triage verdict", async () => {
    const database = openSqliteDatabase(await databasePath());
    const projectId = insertProject(database, "triage-null");
    const scanId = insertScan(database, projectId);
    const issueId = insertIssue(database, projectId, scanId, "triage-null-paths");
    const insert = (result: unknown) => database.prepare(`
      INSERT INTO triage_results (issue_id, verdict, severity, impact_tags, result)
      VALUES (?, 'TP', 'critical', '["runtime-integrity"]', ?)
    `).run(issueId, JSON.stringify(result));
    expect(() => insert({})).toThrow();
    expect(() => insert({ ...tpTriage, reachability: { ...tpTriage.reachability, verdict: undefined } })).toThrow();
    expect(() => insert({ ...tpTriage, reachability: { ...tpTriage.reachability, confidence: undefined } })).toThrow();
    expect(() => insert({ ...tpTriage, severity: { ...tpTriage.severity, level: undefined } })).toThrow();
    expect(() => database.prepare(`
      INSERT INTO triage_results (issue_id, verdict, severity, impact_tags, result)
      VALUES (?, 'FP', NULL, NULL, '{}')
    `).run(issueId)).toThrow();
    expect(() => database.prepare(`
      INSERT INTO triage_results (issue_id, verdict, severity, impact_tags, result)
      VALUES (?, 'Uncertain', 'critical', '["runtime-integrity"]', '{}')
    `).run(issueId)).toThrow();
    expect(database.prepare("SELECT count(*) AS count FROM triage_results WHERE issue_id = ?").get(issueId)).toEqual({ count: 0 });
    database.close();
  });

  it("accepts all remediation outcomes only for TP findings and rejects malformed outcome shapes", async () => {
    for (const outcome of ["generated", "uncertain", "manual_required"] as const) {
      const database = openSqliteDatabase(await databasePath(`${outcome}.sqlite`));
      const { findingId } = insertGraph(database, "TP", outcome, outcome);
      expect((database.prepare("SELECT outcome FROM remediation_results WHERE finding_id = ?").get(findingId) as { outcome: string }).outcome).toBe(outcome);
      database.close();
    }

    const database = openSqliteDatabase(await databasePath("remediation-invalid.sqlite"));
    const projectId = insertProject(database, "remediation-invalid");
    const scanId = insertScan(database, projectId);
    for (const verdict of ["FP", "Uncertain"] as const) {
      const issueId = insertIssue(database, projectId, scanId, `remediation-${verdict}`);
      const findingId = insertFinding(database, issueId, verdict);
      database.prepare("INSERT INTO scan_findings VALUES (?, ?)").run(scanId, findingId);
      insertTriage(database, issueId, verdict);
      expect(() => insertRemediation(database, findingId)).toThrow(/requires TP/u);
    }
    const issueId = insertIssue(database, projectId, scanId, "bad-remediation-shape");
    const findingId = insertFinding(database, issueId, "bad-shape");
    database.prepare("INSERT INTO scan_findings VALUES (?, ?)").run(scanId, findingId);
    insertTriage(database, issueId, "TP");
    expect(() => database.prepare("INSERT INTO remediation_results VALUES (?, 'generated', ?)")
      .run(findingId, JSON.stringify(manualRemediation))).toThrow();
    database.close();
  });

  it("rejects NULL-producing missing remediation paths", async () => {
    const database = openSqliteDatabase(await databasePath());
    const projectId = insertProject(database, "remediation-null");
    const scanId = insertScan(database, projectId);
    const issueId = insertIssue(database, projectId, scanId, "remediation-null-paths");
    const findingId = insertFinding(database, issueId, "remediation-null");
    database.prepare("INSERT INTO scan_findings VALUES (?, ?)").run(scanId, findingId);
    insertTriage(database, issueId, "TP");
    const insert = (result: unknown) => database.prepare(`
      INSERT INTO remediation_results (finding_id, outcome, result)
      VALUES (?, 'generated', ?)
    `).run(findingId, JSON.stringify(result));
    expect(() => insert({})).toThrow();
    expect(() => insert({ ...generatedRemediation, outcome: undefined })).toThrow();
    expect(() => insert({ ...generatedRemediation, remediationConfidence: undefined })).toThrow();
    expect(() => database.prepare(`
      INSERT INTO remediation_results (finding_id, outcome, result)
      VALUES (?, 'uncertain', '{}')
    `).run(findingId)).toThrow();
    expect(() => database.prepare(`
      INSERT INTO remediation_results (finding_id, outcome, result)
      VALUES (?, 'manual_required', '{}')
    `).run(findingId)).toThrow();
    expect(database.prepare("SELECT count(*) AS count FROM remediation_results WHERE finding_id = ?").get(findingId)).toEqual({ count: 0 });
    database.close();
  });

  it("requires a complete analysis graph before completion", async () => {
    const database = openSqliteDatabase(await databasePath());
    const projectId = insertProject(database, "graph");
    const scanId = insertScan(database, projectId);
    const issueId = insertIssue(database, projectId, scanId);
    expect(() => database.prepare("UPDATE scans SET stage = 'completed' WHERE id = ?").run(scanId)).toThrow(/complete analysis graph/u);
    const findingId = insertFinding(database, issueId);
    database.prepare("INSERT INTO scan_findings VALUES (?, ?)").run(scanId, findingId);
    expect(() => database.prepare("UPDATE scans SET stage = 'completed' WHERE id = ?").run(scanId)).toThrow(/complete analysis graph/u);
    insertTriage(database, issueId, "TP");
    expect(() => database.prepare("UPDATE scans SET stage = 'completed' WHERE id = ?").run(scanId)).toThrow(/complete analysis graph/u);
    insertRemediation(database, findingId);
    expect(() => database.prepare("UPDATE scans SET stage = 'completed' WHERE id = ?").run(scanId)).not.toThrow();
    database.close();
  });

  it("requires every first-seen finding to be registered, not merely one finding per issue", async () => {
    const database = openSqliteDatabase(await databasePath());
    const projectId = insertProject(database, "all-first-seen-findings");
    const scanId = insertScan(database, projectId);
    const issueId = insertIssue(database, projectId, scanId);
    const firstFindingId = insertFinding(database, issueId, "registered");
    insertFinding(database, issueId, "unregistered");
    database.prepare("INSERT INTO scan_findings VALUES (?, ?)").run(scanId, firstFindingId);
    insertTriage(database, issueId, "FP");
    expect(() => database.prepare("UPDATE scans SET stage = 'completed' WHERE id = ?").run(scanId)).toThrow(/complete analysis graph/u);
    database.close();
  });

  it("rejects a later changed finding orphan before completing its project scan", async () => {
    const database = openSqliteDatabase(await databasePath());
    const { projectId, scanId, issueId } = insertGraph(database, "TP", "published");
    database.prepare("UPDATE scans SET stage = 'completed' WHERE id = ?").run(scanId);
    const nextScanId = insertScan(database, projectId);
    const orphanId = insertFinding(database, issueId, "orphan");
    expect(() => database.prepare("UPDATE scans SET stage = 'completed' WHERE id = ?").run(nextScanId)).toThrow(/complete analysis graph/u);
    database.prepare("INSERT INTO scan_findings VALUES (?, ?)").run(nextScanId, orphanId);
    insertRemediation(database, orphanId);
    expect(() => database.prepare("UPDATE scans SET stage = 'completed' WHERE id = ?").run(nextScanId)).not.toThrow();
    database.close();
  });

  it.each(["FP", "Uncertain"] as const)("completes a %s graph without remediation", async (verdict) => {
    const database = openSqliteDatabase(await databasePath());
    const { scanId, findingId } = insertGraph(database, verdict, verdict.toLowerCase());
    expect(database.prepare("SELECT count(*) AS count FROM remediation_results WHERE finding_id = ?").get(findingId))
      .toEqual({ count: 0 });
    expect(() => database.prepare("UPDATE scans SET stage = 'completed' WHERE id = ?").run(scanId)).not.toThrow();
    database.close();
  });

  it("reuses one finding across same-SHA scans and requires remediation only for changed TP evidence", async () => {
    const database = openSqliteDatabase(await databasePath());
    const { projectId, scanId, issueId, findingId } = insertGraph(database, "TP", "first");
    database.prepare("UPDATE scans SET stage = 'completed' WHERE id = ?").run(scanId);

    const secondScanId = insertScan(database, projectId);
    database.prepare("INSERT INTO scan_findings VALUES (?, ?)").run(secondScanId, findingId);
    database.prepare("UPDATE scans SET stage = 'completed' WHERE id = ?").run(secondScanId);

    const thirdScanId = insertScan(database, projectId);
    const changedFindingId = insertFinding(database, issueId, "changed");
    database.prepare("INSERT INTO scan_findings VALUES (?, ?)").run(thirdScanId, changedFindingId);
    expect(() => database.prepare("UPDATE scans SET stage = 'completed' WHERE id = ?").run(thirdScanId)).toThrow(/complete analysis graph/u);
    insertRemediation(database, changedFindingId);
    database.prepare("UPDATE scans SET stage = 'completed' WHERE id = ?").run(thirdScanId);

    expect(database.prepare("SELECT count(*) AS count FROM issues").get()).toEqual({ count: 1 });
    expect(database.prepare("SELECT count(*) AS count FROM triage_results").get()).toEqual({ count: 1 });
    expect(database.prepare("SELECT count(*) AS count FROM findings").get()).toEqual({ count: 2 });
    expect(database.prepare("SELECT count(*) AS count FROM scan_findings").get()).toEqual({ count: 3 });
    database.close();
  });

  it("does not allow a failed scan to retain a published graph", async () => {
    const database = openSqliteDatabase(await databasePath());
    const { scanId } = insertGraph(database);
    expect(() => database.prepare("UPDATE scans SET stage = 'failed', error = 'Failed.' WHERE id = ?").run(scanId)).toThrow(/cannot publish/u);
    database.close();
  });
});

describe("Zod-validated row decoding", () => {
  it("decodes every persisted shape through canonical contracts", async () => {
    const database = openSqliteDatabase(await databasePath());
    const { projectId, scanId, issueId, findingId } = insertGraph(database);
    database.prepare("UPDATE scans SET stage = 'completed' WHERE id = ?").run(scanId);
    expect(decodeProjectRow(database.prepare("SELECT * FROM projects WHERE id = ?").get(projectId)!)).toMatchObject({ id: projectId, stage: "completed" });
    expect(decodeScanRow(database.prepare("SELECT * FROM scans WHERE id = ?").get(scanId)!)).toMatchObject({ id: scanId, stage: "completed" });
    expect(decodeIssueRow(database.prepare("SELECT * FROM issues WHERE id = ?").get(issueId)!)).toMatchObject({ id: issueId, firstSeenScanId: scanId });
    expect(decodeFindingRow(database.prepare("SELECT * FROM findings WHERE id = ?").get(findingId)!)).toMatchObject({ id: findingId, issueId });
    expect(decodeScanFindingRow(database.prepare("SELECT * FROM scan_findings WHERE scan_id = ?").get(scanId)!)).toEqual({ scanId, findingId });
    expect(decodeTriageResultRow(database.prepare("SELECT * FROM triage_results WHERE issue_id = ?").get(issueId)!)).toMatchObject({ issueId, verdict: "TP" });
    expect(decodeRemediationResultRow(database.prepare("SELECT * FROM remediation_results WHERE finding_id = ?").get(findingId)!)).toMatchObject({ findingId, outcome: "generated" });
    database.close();
  });

  it("rejects invalid JSON, hash disagreement, and contract-invalid rows", async () => {
    const validProject = { id: 1, name: "Example", repository_url: "https://github.com/example/project", stage: "queued", security_model: null, error: null, created_at: createdAt };
    expect(() => decodeProjectRow({ ...validProject, repository_url: "https://example.com/repo" })).toThrow();
    expect(() => decodeProjectRow({ ...validProject, security_model: "not-json" })).toThrow();
    expect(() => decodeScanRow({ id: 1, project_id: 1, commit_sha: null, stage: "completed", error: null, created_at: createdAt })).toThrow();
    expect(() => decodeIssueRow({ id: 1, project_id: 1, fingerprint: "fp", first_seen_scan_id: 1, rule_id: "rule", cwe: "95", title: "Title", description: "Description", created_at: createdAt })).toThrow();
    expect(() => decodeFindingRow({ id: 1, issue_id: 1, sarif_hash: "0".repeat(64), sarif: "{}", created_at: createdAt })).toThrow(/does not match/u);
    expect(() => decodeTriageResultRow({ issue_id: 1, verdict: "FP", severity: null, impact_tags: null, result: "not-json" })).toThrow();
    expect(() => decodeRemediationResultRow({ finding_id: 1, outcome: "manual_required", result: JSON.stringify({ ...manualRemediation, extra: true }) })).toThrow();
  });

  it("does not expose raw local paths or database content in schema errors", async () => {
    const path = await databasePath("sensitive.sqlite");
    const database = openSqliteDatabase(path);
    database.exec("CREATE TABLE tampered (secret TEXT) STRICT");
    database.close();
    let error: unknown;
    try {
      openSqliteDatabase(path);
    } catch (caught) {
      error = caught;
    }
    expect(error).toBeInstanceOf(DatabaseSchemaError);
    expect(String(error)).not.toContain(path);
    expect(await readFile(path)).toBeInstanceOf(Buffer);
  });
});
