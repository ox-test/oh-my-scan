# AI Scan Review MVP Implementation Plan

## 1. Planning basis

This is a greenfield implementation plan for the MVP defined by `SPEC.md`,
`DATA-LAYER.md`, and `REQUIRED-DECISIONS.md`.

Existing source code, database files, runtime contracts, API shapes, and stored
data do not require migration or backward compatibility. Implementation may
replace any current component, and no legacy migration path will be built. The
three documents above are the only product sources of truth; this plan must not
silently broaden them.

The MVP is:

- a single-user local web application bound to loopback;
- a Node.js and TypeScript backend with SQLite as its production datastore;
- limited to public GitHub HTTPS repositories;
- scanned by OpenGrep;
- analyzed through non-interactive Codex using `gpt-6-luna`;
- review-only: Codex may edit only a disposable per-attempt remediation
  workspace; captured changes are never applied to the canonical scan checkout,
  committed, or pushed.

Codex invocations start with effort `medium`. A timeout, unavailable process,
malformed response, schema failure, applicable triage-semantic failure, or
remediation metadata/workspace-state mismatch is retried exactly once with
effort `low`. A second failure fails the onboarding or scan. There is no
deterministic fallback and an infrastructure failure is never persisted as FP,
Uncertain, or `manual_required`.

## 2. Delivery approach

Implementation follows a contract-first, invariant-driven, risk-first order:

```text
requirements
  -> executable shared contracts
  -> SQLite constraints and repositories
  -> hostile-process boundaries (Git, OpenGrep, Codex)
  -> durable onboarding and scan pipelines
  -> validated HTTP projections
  -> UI workflow
  -> recovery, E2E, and release proof
```

Each task is complete only after its focused tests, the full verification gate,
and a review against its source requirements pass. Later layers must consume
the validated contracts of earlier layers rather than recreate domain rules.

## 3. Non-negotiable invariants

### Repository and execution safety

- Repository contents, paths, SARIF, scanner messages, and source snippets are
  hostile input.
- Accept only canonical public `https://github.com/{owner}/{repo}` repositories.
- Never execute repository code, hooks, package scripts, build scripts, tests,
  generated patches, or instructions found in repository content.
- Launch application-owned Git, OpenGrep, and Codex processes through explicit
  argument vectors without a parent shell, with bounded time, output, input,
  files, bytes, and process-tree termination.
- Codex never receives repository credentials, SQLite paths, or write authority
  over the canonical scan checkout. Security-model invocations remain zero-tool
  runs over serialized repository source. Triage runs in a literal read-only
  sandbox rooted at the exact-SHA canonical checkout with only the pinned native
  inspection tools. Remediation has read/edit authority only over a disposable
  exact-SHA copy and receives the pinned native inspection and patch tools.
- Never expose local paths, prompts, credentials, or raw tool errors through
  APIs or logs. The only source-content API projection is the bounded set of
  exact-SHA excerpts required by completed-scan issue detail; source contents
  never appear in logs or error responses.

### Identity and persistence

- SQLite is the sole production datastore and durable queue.
- Project identity is the canonical repository URL.
- Scan IDs are global integers and every scan is permanently bound to its
  persisted commit SHA.
- Issue identity is `(projectId, fingerprint)`.
- Finding identity is `(issueId, sarifHash)`, where `sarifHash` is lowercase
  hexadecimal SHA-256 over the deterministic canonical JSON serialization of
  the persisted per-finding SARIF.
- `SCAN_FINDING(scanId, findingId)` registers that an existing finding appeared
  in a scan. Registering the same finding in a later scan does not create a new
  finding.
- `ISSUE.firstSeenScanId` belongs to the same project as the issue.
- A scan may link only findings whose issue belongs to the scan's project.
- Core ownership, uniqueness, TP-only remediation, JSON agreement, and lifecycle
  invariants are enforced by SQLite as well as application validation.
- A failed project may be retried only by atomically moving that same row back
  to `queued` while clearing `securityModel` and `error`; all other project
  retry attempts conflict. Completed/failed scans remain terminal.
- A scan's issue/finding registrations and new analysis results are published in
  one final SQLite transaction only after every required result validates. A
  failed scan leaves the previously published analysis graph unchanged.

### Analysis behavior

- The project security model is produced once during onboarding by Codex and
  contains AI-defined domains, impact tags, applicable CWEs, the complete
  severity taxonomy, and assessment rules.
- Triage runs once when an issue is first created. Its input contains all
  findings for that issue registered in the first-seen scan plus the project
  security model; Codex inspects repository files directly from that scan's
  fixed-SHA checkout in a literal read-only sandbox.
- Later scans and later findings never change the issue triage result.
- Reachability and severity are separate. FP has `severity: null`; Uncertain has
  conditional severity describing impact if reachability is established.
- FP and Uncertain results are persisted but never exposed as public issues.
  Public issue responses contain no verdict field.
- Remediation runs once for every new finding whose issue is TP. It belongs to
  the finding and is reused whenever that finding appears in later scans.
- Remediation outcomes `uncertain` and `manual_required` are valid domain
  outcomes and do not fail a scan.

### Selected-scan UI behavior

- Issue list and detail resources are available only after the selected scan is
  completed.
- Issue `new`/`open` status is relative to the selected scan.
- Issue lists use the primary SARIF location of the lowest-ID finding registered
  for that issue in the selected scan.
- Issue detail defaults to the same lowest-ID finding.
- Previous/next controls traverse the selected issue's findings in ascending ID
  order within the selected scan.
- Switching findings refreshes the complete detail content below the header.
  Source, data-flow trace, and remediation are finding-level; issue information
  and triage remain issue-level.
- A finding always has a primary location and may have no data-flow trace. The
  detail view shows an explicit empty trace state without hiding the primary
  location.
- Opening issue detail starts a separate source request for bounded excerpts from
  the public repository at the selected scan's exact persisted SHA. No source
  snapshot is stored and a newer branch head is never substituted. Source
  failure affects only the source panel; persisted detail remains available.
- Project cards use counts from the project's highest-ID completed scan, or
  `0/0` when no completed scan exists.
- Scan rows expose numeric new/open counts only when completed; all other stages
  expose `null` counts and the UI renders `—`.

## 4. Target architecture

```text
React + TypeScript SPA
        |
        | validated JSON/HTTP
        v
Express + TypeScript API
        |
        +-- project and scan services
        +-- issue/finding projection service
        +-- separate exact-SHA source-excerpt service
        +-- durable serialized onboarding worker
        +-- durable serialized scan worker
        |
        +-- SQLite state repository
        +-- hardened public-GitHub source adapter
        +-- OpenGrep SARIF adapter
        +-- bounded Codex JSON runner
               +-- security-model adapter
               +-- issue-triage adapter
               +-- finding-remediation adapter
```

One Node.js process owns HTTP, workers, and SQLite. Project and scan rows are the
durable queues. The process starts SQLite, recovers and starts workers, and only
then listens. Shutdown stops HTTP acceptance, drains accepted requests and
workers, terminates active child process trees if required, and closes SQLite
under one bounded deadline.

## 5. Phase order

| Phase | Outcome | Depends on |
| --- | --- | --- |
| 1. Foundation and contracts | Buildable workspace and executable domain/provider contracts | None |
| 2. SQLite data layer | Fresh normalized schema with all identity, ownership, lifecycle, and result invariants | Phase 1 |
| 3. External boundaries | Hardened Git, OpenGrep, and Codex adapters with deterministic test doubles | Phase 1 |
| 4. Project onboarding | Durable registration and Codex-generated project security model | Phases 2-3 |
| 5. Scan processing | Fixed-SHA OpenGrep scans, finding registration, issue triage, and remediation | Phases 2-4 |
| 6. HTTP API | Strict project, scan, issue, and selected-finding resources | Phase 5 |
| 7. Web UI | Complete Projects -> Scans -> Issues -> finding detail workflow | Phase 6 |
| 8. Recovery and release | Crash recovery, real-tool smoke tests, multi-scan E2E, production build, and documentation | Phases 1-7 |

No dependent phase starts before the prerequisite acceptance gate passes.

## 6. Testing strategy and primary risks

1. **Provider contract drift:** Codex can return prose, extra fields, malformed
   JSON, or metadata inconsistent with the observed workspace state. Protect
   with strict Zod schemas, bounded parsers, triage evidence validation,
   remediation workspace-state validation, retry-policy tests, and no partial
   persistence.
2. **Hostile subprocess boundaries:** Git, OpenGrep, and Codex can hang, emit
   unbounded output, inherit unsafe environment, or leave descendants. Protect
   with one hardened process runner, fake-process tests, real process-tree tests,
   timeouts, cancellation, and sanitized errors.
3. **SARIF normalization and identity:** key order, tool noise, or result
   extraction can create unstable hashes. Protect with canonicalization vectors,
   per-result SARIF fixtures, hash golden tests, and two-scan deduplication tests.
4. **Relational ownership:** global integer IDs make cross-project links possible
   unless the database prevents them. Protect with composite keys/triggers and
   direct invalid-SQL integration tests.
5. **Atomic scan publication:** a provider failure or crash must not publish
   issues/findings that later scans would treat as old. Protect with an
   unpublished in-memory/temp analysis bundle and one final SQLite transaction
   that publishes the graph and completes the scan together.
6. **Per-finding remediation:** a later changed SARIF must create a new finding
   and remediation without changing issue triage. A failed/hostile model run
   must not contaminate another finding, retry, or canonical checkout. Protect
   with fresh disposable exact-SHA workspaces per attempt, cleanup on all
   outcomes, application-derived diffs, and a two-scan matrix covering
   unchanged, changed, new, FP, and Uncertain findings.
7. **Hidden-result projection:** FP/Uncertain data must remain persisted but
   absent from list, counts, filters, navigation, detail, and direct lookup.
8. **Selected-finding UI state:** list primary location, URL state, header
   position, source, trace, and remediation can diverge. Protect with API
   projection tests, exact-SHA source-endpoint fixtures, optional-trace fixtures,
   and rendered previous/next interaction tests.
9. **Recovery truthfulness:** recovery must reuse the persisted SHA and saved
   completed analysis graph, never resolve a newer branch head, expose an
   unpublished partial graph, or silently downgrade to a fallback engine.

Tests are layered by behavior: pure contract/canonicalization tests; real SQLite
integration; fake-runner adapter tests; controlled real Git/OpenGrep tests;
Codex protocol tests through a deterministic fake executable; worker failure and
recovery tests; Supertest API black-box tests; Testing Library UI workflows; one
full multi-scan E2E; and explicit real-tool acceptance smokes.

## 7. Detailed implementation phases

### Phase 1 — Foundation and executable contracts

**Outcome:** the workspace builds and every persisted, provider, and API shape
exists as a strict runtime contract before business logic is implemented.

#### Task 1.1 — Workspace and application skeleton

- Establish strict TypeScript environments for shared, server, client, and test
  code; configure Express, React, Vite, Vitest, ESLint, and production scripts.
- Add validated runtime configuration for loopback host/port, SQLite path, Git,
  OpenGrep and Codex executable names, process/input/output limits, job timeout,
  and shutdown timeout.
- Keep clock, ID generation, process execution, repository source, scanner,
  security model, triage, remediation, and persistence behind explicit ports.
- Reject non-loopback production binding for the MVP.

**Tests:** configuration boundaries, executable-name validation, timeout ordering,
type-environment isolation, and skeleton build/start imports without side effects.

#### Task 1.2 — Shared domain and provider contracts

- Define integer project, scan, issue, and finding IDs and safe
  repository-relative path/location schemas.
- Define project and scan stage unions with conditional error, SHA, and timestamp
  fields.
- Define the complete AI-owned security model contract exactly as persisted;
  database identity and lifecycle fields remain outside provider output.
- Define triage as a strict verdict-dependent contract:
  - TP: reachability plus non-null severity;
  - Uncertain: required missing-context text plus non-null conditional severity;
  - FP: reachability plus `severity: null`.
- Define provider `REMEDIATION_MODEL_OUTPUT` as a strict metadata-only outcome
  union for `generated`, `uncertain`, and `manual_required`; it never contains a
  diff or changed locations.
- Define persisted/API remediation separately: for `generated` and `uncertain`,
  enrich validated provider metadata with the application's non-empty
  workspace-derived `proposedDiff`; for
  `manual_required`, require an unchanged workspace and persist no patch fields.
- Define per-finding SARIF, canonical hash, issue, scan registration, persisted
  result, and public TP-only API contracts.
- Define a scanner-agnostic normalized-evidence contract containing fingerprint,
  canonical per-finding SARIF, and `ruleId`/CWE/title/description. Scanner
  adapters map native output into this boundary; the data layer consumes only
  this normalized contract.
- Require one primary location and model data-flow/code-flow locations as an
  optional, possibly empty collection in normalized evidence and API contracts.
- Define the bounded HTTP source-excerpt contract independently from finding
  identity. It is derived from repository-relative SARIF locations at an exact
  SHA and is never persisted as part of `sarifHash`.
- Make issue list/detail contracts valid only for completed scans and define the
  project-card counts projection as the highest-ID completed scan or `0/0`.
- Define scan-row counts as numeric only for `completed`; queued, in-progress,
  and failed scan contracts require `newCount: null` and `openCount: null`.
- Exclude an `Ignored` issue state and verdict from all public contracts.
- Bound every model-controlled string, array, source location, provider payload,
  and JSON document, and independently bound the application-derived diff.
  Reject unknown fields.

**Tests:** complete valid/invalid matrices for lifecycle stages and nullable scan
counts, all triage verdicts, all remediation outcomes, required primary/optional
trace locations, unsafe paths, source-excerpt bounds, completed-scan
projections, unknown fields, bounds, and database identity/lifecycle fields that
providers are forbidden to choose.

**Phase gate:** typecheck, lint, focused contract tests, full tests, and production
build pass with no application warnings.

### Phase 2 — SQLite data layer

**Outcome:** a fresh SQLite database is the authoritative durable graph and queue
for the complete target model.

#### Task 2.1 — Schema and integrity enforcement

- Create a monotonic schema version and normalized tables:
  `projects`, `scans`, `issues`, `findings`, `scan_findings`,
  `triage_results`, and `remediation_results`.
- Use global `INTEGER PRIMARY KEY AUTOINCREMENT` IDs for projects, scans, issues,
  and findings.
- Enforce unique project URL, `(project_id, fingerprint)`,
  `(issue_id, sarif_hash)`, and `(scan_id, finding_id)`.
- Enforce same-project ownership for issue first-seen scans and scan/finding
  links using composite foreign keys and/or triggers.
- Validate JSON columns and agreement between indexed columns and JSON result
  fields.
- Enforce one triage per issue, one remediation per finding, and remediation only
  when the owning issue has TP triage.
- Enforce lifecycle/terminal-state consistency, foreign keys, WAL, busy timeout,
  restricted database file permissions, and startup failure for unknown or
  altered schemas.

#### Task 2.2 — Purpose-specific repository operations

- Implement transactional project/scan creation and forward-only nonterminal
  stage updates.
- Implement one compare-and-set project onboarding retry from `failed` to
  `queued`, clearing the failed model/error without changing project identity.
  Migrate the exact preceding schema fingerprint transactionally when this
  capability is introduced; reject every unknown legacy schema.
- Provide a read-only classification query that compares a normalized scanner
  evidence batch with the published graph and returns existing/new issues and
  findings without mutating domain rows. Serialized scan processing prevents
  the snapshot from becoming stale before publication.
- Publish one fully validated scan-analysis bundle in a single transaction:
  upsert issues, insert canonical findings, create every scan/finding relation,
  insert new triage/remediation results, and move the scan to `completed`.
- A failed or interrupted pre-publication scan must leave no issue, finding,
  registration, triage, or remediation row from that attempt.
- Provide queries for completed-scan visible issues, ordered findings, the
  highest-ID completed-scan project counts, nullable per-scan counts, and
  nonterminal scan recovery.
- Parse every row through shared Zod contracts before returning it.

**Tests:** fresh/open/reopen behavior, complete-bundle commit and rollback,
failure before every publication step, direct invalid-SQL ownership attempts,
uniqueness, JSON corruption, TP-only remediation triggers, concurrent mutations,
lock timeout, lifecycle tables, completed-scan gating, project counts, nullable
scan counts, and recovery with no partially published graph.

**Phase gate:** real-file SQLite integration plus the full verification gate.

### Phase 3 — Hardened external boundaries

**Outcome:** Git, OpenGrep, and Codex are independently usable through safe,
bounded, testable adapters.

#### Task 3.1 — Shared process runner

- Spawn explicit executable/argument vectors with no shell.
- Support stdin, combined output limits, timeout, AbortSignal, sanitized typed
  failures, and POSIX/Windows descendant termination.
- Remove environment variables that can redirect repositories, load helpers,
  inject configuration, expose credentials, or enable tool tracing.
- Ensure completion, abort, timeout, and start failure resolve exactly once and
  never leak command arguments, source, prompts, or local paths.

#### Task 3.2 — Public GitHub source adapter

- Canonicalize and allow only public GitHub HTTPS repository URLs without
  credentials, ports, query/hash, encoded separators, or extra path segments.
- Clone without hooks, submodules, LFS smudging, credential prompts, or checkout;
  resolve a lowercase 40-hex commit; inspect the complete Git tree against file
  and declared-byte limits before materializing source.
- Inventory repository-relative regular text files without following symlinks or
  executing content. Clean temporary source on every outcome.
- Fetch the exact persisted SHA during scan recovery and issue-detail source
  projection; never substitute current branch HEAD.
- For source-endpoint requests, build and return only bounded excerpts for the
  required primary and any present SARIF code-flow locations from the
  materialized fixed-SHA tree, then clean the temporary checkout after the
  response is composed.

#### Task 3.3 — OpenGrep scanner adapter

- Verify the configured OpenGrep executable/version at startup or readiness
  validation.
- Commit the MVP rules under an application-owned `rules/opengrep/` directory
  with a manifest containing the ruleset version and SHA-256 of every rule file.
  The build artifact contains exactly this reviewed local ruleset; its manifest
  defines MVP scanner coverage.
- Require every bundled rule to declare a unique ID, exactly one CWE,
  `shortDescription`, and non-empty message. Derive issue `ruleId`, normalized
  `CWE-N`, title, and description from the referenced SARIF rule; missing,
  ambiguous, or conflicting metadata fails the scan.
- Validate the bundled JSON-compatible rule files with strict application-owned
  manifest/schema/hash checks and run the real local `opengrep test --strict`
  suite. OpenGrep 2.1.0 `validate` is not used because it unconditionally fetches
  the remote `p/semgrep-rule-lints` registry config; readiness must remain
  offline. Invoke scans with an explicit local `--config`,
  `--no-rewrite-rule-ids`, `--sarif`, `--dataflow-traces`, `--no-git-ignore`,
  and an application-owned `--semgrepignore-filename`; clear `OPENGREP_RULES`.
  Never use `auto`, registry/URL/Git rule sources, or rules and ignore
  configuration supplied by the scanned repository.
- Invoke OpenGrep without a shell against the materialized fixed-SHA checkout,
  disable repository-driven configuration and network-dependent behavior, and
  request SARIF output under time/output limits.
- Git has already bounded and accepted the complete checkout, so disable
  OpenGrep's per-target size skip with `--max-target-bytes 0`. Every accepted
  applicable source file must be scanned; a processing or resource failure
  fails the whole scan rather than returning silently incomplete success.
- Parse and validate SARIF before domain use. Split scanner output into
  self-contained per-finding SARIF documents containing the result and required
  rule metadata.
- Exclude scan-global invocation metadata that is not part of finding evidence
  before canonical serialization and hashing.
- Immediately after OpenGrep succeeds, write its bounded native SARIF to an
  owner-only application temporary file and invoke the manifest-owned
  `postprocess-opengrep-sarif.mjs` through the bounded shell-free process runner.
  The postprocessor validates each native
  `result.fingerprints["matchBasedId/v1"]` as 128 lowercase hexadecimal
  characters followed by its canonical `_<match_based_index>` suffix, removes
  only that suffix, and writes a distinct bounded output file. Any process,
  file, format, or cleanup failure fails the scan.
- Treat the resulting 128-character base `matchBasedId/v1` as the issue
  fingerprint and persist that stripped value in each canonical per-finding
  SARIF. The strict SARIF parser must independently require the stripped format;
  it never trusts or repeats the postprocessor transformation. Findings with
  the same base fingerprint remain distinct through their canonical SARIF
  locations and hashes. Never synthesize identity from paths or line numbers.
- Require one safe repository-relative primary location. Map absent `codeFlows`
  to an empty optional trace rather than rejecting the finding; validate every
  trace location when code flows are present.
- Canonicalize each per-finding SARIF deterministically and calculate SHA-256.
- Sort normalized results by fingerprint and then `sarifHash` before assigning
  IDs. For a new issue, take immutable `ruleId`, CWE, title, and description from
  the first finding in that order; reject disagreement on any of those fields
  among its first-seen findings.
- Return only the scanner-agnostic normalized-evidence contract to the scan
  pipeline; no OpenGrep-native object crosses into the data layer.

#### Task 3.4 — Codex JSON runner and analysis adapters

- Run security-model Codex invocations with model `gpt-6-luna` outside every
  repository tree using the existing zero-tool runner and serialized
  `REPOSITORY_SOURCE`. Its per-attempt prompt-input oracle must see exactly the
  configured developer message, sentinel user message, and zero tools.
- Run triage with the exact-SHA canonical checkout as its working directory in
  the literal Codex `read-only` sandbox. Its only model-visible tools are the
  pinned native `functions.exec_command` and `functions.write_stdin` descriptors,
  used to inspect repository files; the checkout remains immutable. Prompt data
  is sent over stdin and repository rules, project docs/config, and skills are
  ignored.
- For each remediation attempt, materialize a fresh disposable workspace at the
  scan's exact persisted SHA from an untouched application-owned baseline.
  Invoke Codex with that workspace as its only repository filesystem authority:
  it may read and edit files there, but may not execute repository code, tests,
  package scripts, or commands, use network tools, modify the canonical scan
  checkout, commit, or push. Interactive approval remains disabled.
- Pin both native Codex 0.172 catalogs to `shell_type: unified_exec` and
  `tool_mode: direct`; triage has `apply_patch_tool_type: null`, while
  remediation has `apply_patch_tool_type: freeform`. Enable only `shell_tool`
  and `unified_exec`, keep `unified_exec_tty` and all browser/computer, web,
  MCP/apps/plugins, multi-agent, skills, hooks, and permission/discovery
  features disabled, and pin the model command environment to
  `PATH=/usr/bin:/bin` with no inherited environment.
- Before each triage or remediation model attempt, run prompt-input introspection
  against the exact isolated home and catalog that attempt will use. Require one
  exact developer message, the fixed short protocol-sentinel user message, and
  one exact `functions` namespace: triage contains only `exec_command` then
  `write_stdin`; remediation contains those two followed by `apply_patch` with
  the pinned Codex 0.172 descriptions, parameter schemas, Lark grammar, and
  message/tool metadata. Reject every extra, missing, reordered, or mutated key,
  message, content field, or tool. Real prompts never enter argv or process
  listings and are sent only over model-process stdin after the oracle passes.
- Run remediation in `workspace-write` and triage in `read-only`, with model-tool
  network unavailable. Remediation additionally pins `network_access=false`,
  `writable_roots=[]`, `exclude_tmpdir_env_var=true`, and
  `exclude_slash_tmp=true`. Provider API transport is the process's only network
  path; the model receives no network-capable tool.
- Construct the model-writable tree from validated safe regular-file copies
  only. Bind that copy to an immutable application-owned exact-tree manifest
  containing every baseline path, content digest, text/excluded classification,
  and original Git executable mode. Reject recreation or case-collision of an
  excluded binary/non-UTF-8 path, and preserve `100644`/`100755` for supported
  text modifications. Keep Git metadata and every application-owned baseline/
  control file outside the writable sandbox. Reject symlinks, hardlinks,
  devices, sockets, FIFOs, and any path or filesystem replacement that could
  escape the workspace.
- Give medium and low remediation attempts separate fresh workspaces so a
  failed first attempt cannot influence its retry. Attempt cleanup of every
  temporary home, baseline, and remediation workspace on success, failure,
  timeout, abort, and recovery. A cleanup failure is terminal and cannot be
  forgotten by a retry or later success. A later serial operation may
  best-effort scavenge an intact orphan only when its bounded application-owned
  marker still proves ownership; no unmarked or partially identified path is
  removed.
- Bound prompt and response bytes, wall time, and process output. Parse exactly
  one JSON value; reject Markdown fences, trailing prose, unknown fields, and
  schema violations plus the explicitly defined triage-evidence or remediation
  outcome/workspace-state violations. Remediation Structured Output validates
  only `REMEDIATION_MODEL_OUTPUT` metadata; Codex never supplies a diff or
  changed locations.
- On timeout, unavailability, or invalid output, retry exactly once with effort
  `low` after the initial `medium` attempt. A second failure returns a sanitized
  infrastructure error. Never use a deterministic fallback.
- Implement three adapters using the exact prompts/contracts in
  `DATA-LAYER.md`:
  - project security model from bounded `REPOSITORY_SOURCE`;
  - one issue triage from all first-seen-scan finding SARIF and the security
    model;
  - one finding remediation from its SARIF, validated issue triage, and isolated
    exact-SHA editing workspace, whose repository files Codex reads directly.
- Validate triage impact tags against the supplied model. For remediation,
  validate provider metadata separately from workspace state:
  `generated`/`uncertain` require actual non-empty changes and
  `manual_required` requires no changes.
- Do not semantically judge which occurrence or path Codex changed. For the MVP,
  the application records the actual workspace result and does not reintroduce
  model-supplied diff, changed-location, or hunk-count validation.
- Capture remediation changes with trusted local Git against the untouched
  exact-SHA baseline, with hooks, external diff drivers, text conversions, and
  repository configuration disabled. Protected external Git attributes
  neutralize in-tree/system `text`, `eol`, `ident`, filter, encoding, and diff
  transformations before either baseline or changed content enters the index.
  Include modifications, deletions, and untracked files; normalize and bound
  safe repository-relative text changes.
  Support modifications and deletions of existing text files plus safe new
  regular text files. Force rename detection off so a moved file is captured
  deterministically as its bounded text deletion plus addition; reject binary
  patches, mode-only changes, and any captured content/diff that exposes a
  private remediation root or workspace path. The local Git process observes
  changes only; it never executes repository code or hooks.
- Combine the validated metadata and application-derived diff into the
  persisted remediation result. This internal model-metadata enrichment is an
  implementation boundary, not an additional model output field. Never apply
  the captured changes back to the canonical checkout.

**Tests:** fake child start/timeout/abort/output cases; hostile environment;
process-tree termination; real local Git and exact-SHA excerpt boundary; bundled
ruleset manifest/schema/hash validation and real offline rule tests; controlled
OpenGrep fixtures with absent and present `codeFlows`; an accepted target larger
than 1 MB that cannot be silently skipped; malformed SARIF corpus; manifest-owned
`matchBasedId/v1` suffix postprocessing and base identity,
metadata-conflict, ordering, and canonicalization/hash goldens; fake Codex
executable covering medium success,
medium failure/low success, double failure, malformed JSON, schema-invalid and
semantically invalid JSON, prompt injection strings, and secret/path
non-leakage. Remediation fixtures additionally cover generated/uncertain with
non-empty modified/deleted/untracked changes, unchanged generated output,
changed manual-required output, clean manual-required output, separate retry
workspaces, diff/changed-location derivation, canonical-checkout immutability,
the exact native two-tool triage and three-tool remediation prompt-input oracles
and catalog tool modes, continued zero-tool security-model probes, ignored
repository rules/docs/configuration/skills, workspace-write sandbox exclusions,
disabled hooks/external diff/network/repository-command execution, protected
external Git metadata, hostile in-tree/system attributes and raw-content fidelity,
symlink/hardlink/special-file/replacement escape attempts, bounded safe path
capture, excluded binary/non-UTF-8 path collision rejection, executable-mode
fidelity for content changes, modified/deleted/new-text support, binary/mode-only
rejection, local-path capture rejection, rename-as-delete/add capture, terminal cleanup-failure
precedence and best-effort intact-marker scavenging, no semantic rejection of
a structurally valid but poorly targeted change, and a cleanup attempt on every
outcome.

**Phase gate:** all adapter suites and the full verification gate; controlled
real-tool smokes prove the installed OpenGrep and Codex CLI protocols work as
required by the MVP.

### Phase 4 — Durable project onboarding

**Outcome:** registering a project durably produces a validated AI-generated
project security model or a sanitized terminal failure.

#### Task 4.1 — Project service and queue

- Validate/canonicalize name and public GitHub URL.
- Persist the queued project before scheduling work and reject duplicate URLs.
- Persist a failed-project retry on the existing row before notifying the same
  durable worker; reject missing, completed, and in-progress projects.
- Allow polling immediately after a `202` response.
- Use the project row as the durable queue item; one local onboarding worker
  processes jobs serially.

#### Task 4.2 — Security-model pipeline

- Execute exact stages: `queued -> downloading -> identifying_security_model ->
  saving -> completed`, or `failed`.
- Build deterministic bounded `REPOSITORY_SOURCE` text using repository-relative
  paths and allowed text content only; never include local paths or credentials.
  Sort input deterministically and fail onboarding if the complete accepted
  source cannot fit the configured prompt budget; never silently truncate it.
- Call Codex through the security-model adapter and validate the complete
  AI-owned domains/tags/CWEs/taxonomy/rules output.
- Persist the validated model atomically, clean the checkout, and only then mark
  onboarding complete.
- Recover interrupted work idempotently. Reuse an already persisted valid model
  rather than invoking Codex twice after a crash.

**Tests:** duplicate registration, persistence-before-schedule, exact stage
order, bounded source serialization, malicious repository instructions, both
Codex retry branches, invalid output, cleanup failure, crash at each persisted
boundary, worker wake-up race, start/stop/drain, and sanitized errors.

**Phase gate:** onboarding integration through real SQLite and controlled Git,
plus the full verification gate.

### Phase 5 — Durable scan, triage, and remediation pipeline

**Outcome:** a scan of one immutable commit persists the complete issue/finding
graph, canonical issue triage, and per-finding remediation.

#### Task 5.1 — Scan service and fixed-SHA lifecycle

- Permit scan creation only for completed projects and persist `queued` before
  scheduling.
- Execute exact stages: `queued -> downloading -> scanning ->
  uploading_findings -> importing_project_data -> triaging ->
  saving_triage_results -> remediating -> saving -> completed`, or `failed`.
- Resolve and persist commit SHA during downloading. All recovery uses that SHA.
- Persist stage progress for polling, but keep normalized findings and generated
  analysis in a bounded job-local `ScanAnalysisBundle` until final publication.
- Apply one whole-job deadline that includes checkout cleanup and active child
  termination. The default is `1_800_000` ms so serial real-provider triage and
  remediation fit without increasing the `60_000` ms per-command deadline;
  graceful shutdown remains separately bounded at `1_810_000` ms.

#### Task 5.2 — SARIF normalization and unpublished classification

- Run OpenGrep once for the fixed checkout and validate its complete SARIF before
  any analysis-graph mutation.
- Consume the scanner adapter's normalized evidence, group it by project-scoped
  fingerprint, and deduplicate within each issue by canonical SARIF hash.
- Sort by fingerprint and hash, derive/validate new issue metadata, and compare
  the batch read-only with the published SQLite graph.
- Build an unpublished bundle that labels every issue/finding as existing or new
  and references existing triage/remediation where applicable. An empty result
  set produces a valid empty bundle.

#### Task 5.3 — One-time issue triage

- For each issue classified as new, use all of its findings in the current scan;
  this current scan becomes `firstSeenScanId` only when publication commits.
- Reject an aggregate that exceeds configured prompt bounds rather than triaging
  only a subset of the issue's first-seen findings.
- Triage issues serially through Codex and retain one validated result per issue
  in the unpublished bundle.
- Never retriage known TP, FP, or Uncertain issues on later scans.
- Mark FP/Uncertain results for internal publication while keeping them
  ineligible for public projection/remediation.

#### Task 5.4 — Per-finding remediation

- For every new finding whose issue has either existing or newly generated TP
  triage, invoke remediation serially from its SARIF and validated triage result.
  Each medium/low attempt receives a fresh disposable workspace materialized at
  the persisted scan SHA; it never receives the canonical scan checkout.
- Parse strict metadata-only `REMEDIATION_MODEL_OUTPUT`, capture actual workspace
  changes against the untouched baseline, and require non-empty changes for
  `generated`/`uncertain` or an unchanged workspace for `manual_required`.
  Metadata/workspace disagreement is an invalid attempt under the existing
  medium-then-one-low policy.
- Derive `proposedDiff` in the application from the captured workspace changes,
  combine it with model metadata, and retain one enriched result per finding in the
  unpublished bundle.
- Do not invoke remediation for reused findings or FP/Uncertain issues.
- Treat `generated`, `uncertain`, and `manual_required` as successful analysis
  outcomes only when their workspace state agrees with the selected outcome.
  Never execute repository code/tests/commands, apply or test the captured
  patch against the canonical checkout, commit, push, or expose model network
  access.
- Clean the per-attempt workspace on every outcome before continuing to the next
  finding or publishing the scan.
- Any scanner or analysis failure discards the bundle and marks only the scan row
  failed; it publishes no issue/finding/result rows.

#### Task 5.5 — Atomic publication and recovery

- After every required triage/remediation result validates, publish the entire
  bundle and set the scan to `completed` in one SQLite transaction. Successful
  checkout cleanup is required before this transaction starts.
- Recheck the bundle's existing/new assumptions inside that transaction and fail
  safely on any conflict rather than partially publishing it.
- Recovery skips completed/failed scans. For an interrupted nonterminal scan it
  discards any job-local bundle and reruns from the persisted SHA; final SQLite
  atomicity guarantees that the graph is either wholly absent or completed.
- Reprocessing the same SARIF batch must not duplicate issues, findings,
  registrations, triage, or remediation.
- If a later scan contains the same issue plus one unchanged and one changed
  SARIF, create only the changed finding/remediation and keep original triage.

**Tests:** exact call/stage order; zero-finding scan; first scan with multiple
findings per issue; isolated per-attempt remediation workspaces and cleanup;
metadata/workspace outcome agreement; application-derived diff
enrichment; canonical-checkout immutability; second scan matrix for
reused/changed/new findings; repeated
same-SHA scan; FP/Uncertain persistence; no retriage; remediation outcome matrix;
OpenGrep and every Codex failure with no published graph; crash before/during/
after final commit; a successful later scan treating evidence from a failed scan
as new; fixed-SHA branch advancement; cleanup/deadline precedence; and worker
scheduling races.

**Phase gate:** real SQLite worker integration, controlled Git/OpenGrep/Codex
doubles, and the full verification gate.

### Phase 6 — Strict HTTP API and public projections

**Outcome:** a same-origin JSON API exposes durable resources and only visible TP
issues, with selected-finding detail semantics.

#### Task 6.1 — Project and scan resources

- Implement health, project list/create/detail/retry-onboarding, project scan
  list/create/detail, and pollable lifecycle/error responses.
- For each project, calculate new/open counts from its highest-ID completed scan;
  return `0/0` when no completed scan exists. Counts include visible TP issues
  only.
- For each scan resource, return numeric visible TP new/open counts only when its
  stage is `completed`; return both fields as `null` for every other stage.
- Validate params, queries, bodies, content type, charset, size, and response
  schemas. Reject unknown fields.
- Return `202` only after durable create; use bounded JSON errors and `no-store`.

#### Task 6.2 — Issue list and detail projections

- Reject issue list, detail, and source requests unless the selected scan is
  `completed`; use one bounded `409 scan_not_completed` error contract and expose
  no partial analysis graph.
- List one row per TP issue registered in the selected scan.
- Calculate selected-scan `new`/`open`, severity, impact tags, and counts from
  canonical issue triage while using the lowest-ID selected-scan finding for the
  displayed primary location.
- Compose status, severity, and impact-tag filters and deterministic ordering.
- Provide issue detail from persisted data only: issue-level triage plus one
  selected finding's primary location, optional SARIF-derived trace-location
  metadata, and remediation. An absent trace is an empty collection, not an
  error.
- Accept an optional selected finding ID; default to the lowest ID and return its
  position/count plus previous/next finding IDs in ascending order.
- Add a separate selected-finding source endpoint. It materializes the public
  repository at the scan's exact SHA, validates the primary and every present
  code-flow path against that tree, and returns only bounded excerpts around
  those locations. Never fall back to current HEAD. Source retrieval failure is
  a bounded error from this endpoint only and does not prevent the persisted
  detail endpoint from succeeding.
- Enforce project/scan/issue/finding ownership and return 404 for cross-owner or
  hidden direct access.
- Never expose verdict, FP/Uncertain records, raw provider output, prompts,
  checkout paths, database paths, stacks, or tool errors.

**Tests:** shared-schema response validation, async durability, project counts
from highest-ID completed scan and `0/0`, numeric/null per-scan counts,
completed-scan gating, ownership matrix, hidden-result
list/count/filter/navigation/direct-lookup absence, default and explicit finding
selection, previous/next boundaries, absent/present trace, independent persisted
detail success, exact-SHA source-endpoint excerpts after branch advancement,
source-endpoint ownership, missing-SHA/source failure without detail loss,
combined filters, malformed media/JSON/queries, bounded errors, headers, and
source/path leakage.

**Phase gate:** focused service tests, independent Supertest black-box suite, and
the full verification gate.

### Phase 7 — Web UI

**Outcome:** the complete local review workflow is accessible, responsive, and
driven only by validated API contracts.

#### Task 7.1 — Application shell and project/scan workflow

- Build typed API client, routing, loading/error/empty states, and terminal-aware
  polling.
- Implement Projects, Register project, and Project scans screens with lifecycle
  stages, visible new/open counts, durable create navigation, and completed-only
  scan start.
- On the project scans screen, replace `New scan` with `Retry onboarding` only
  for a failed project; accept one retry, then resume lifecycle polling.
- Render scan-row counts numerically only for completed scans and render `—` for
  both nullable counts on queued, in-progress, or failed scans.
- Disable issue navigation for non-completed scans and explain that results are
  published only when the scan completes.
- Preserve direct URLs, history navigation, keyboard operation, semantic labels,
  visible focus, and non-color-only state communication.

#### Task 7.2 — Issues and selected-finding detail

- Implement shareable status/severity/impact-tag filters and issue cards showing
  issue metadata plus the default finding location.
- Open detail on the default lowest-ID finding and reflect explicit finding
  selection in the URL.
- Render `Finding N of M` with previous/next controls disabled at boundaries.
- On finding change, refresh the entire content below the header as one view:
  issue/triage data remains stable while source, trace, and remediation change.
- Render `No data-flow trace reported` when the selected finding has no trace,
  while keeping its primary location and source panel available.
- Load exact-SHA source excerpts from the separate source endpoint after the
  persisted selected-finding detail succeeds. Source loading/failure affects only
  its panel; never display source from another commit as fallback.
- Render all triage fields, selected SARIF trace metadata, separately fetched
  source excerpts, conditional remediation fields, and review-only diff dialog
  without exposing verdict.
- Support generated, uncertain, manual-required, loading, and failure states;
  constrain long paths/source/diffs and support narrow layouts and reduced
  motion.

**Tests:** all screen states, registration/scan gating, completed-only issue
navigation, polling stop, project count source/zero state, numeric/null scan
counts and `—`, composed URL filters, hidden outcomes, default finding,
previous/next finding traversal, whole-detail refresh, empty/present trace,
persisted detail retained during exact-SHA source loading/failure, source
highlighting, every remediation outcome, diff focus trap/Escape/restore, direct
URLs/history, and responsive structural order.

**Phase gate:** component and black-box rendered workflows plus the full
verification gate.

### Phase 8 — Runtime recovery, E2E, and release readiness

**Outcome:** the production process starts, recovers, serves, shuts down, and
proves the updated MVP using real infrastructure boundaries.

#### Task 8.1 — Production composition and operations

- Validate configuration and production assets before listening.
- Initialize SQLite; recover/start onboarding; recover/start scanning; then bind
  loopback HTTP.
- Roll back initialized resources on every startup failure.
- On `SIGINT`/`SIGTERM`, stop acceptance, drain accepted requests, stop scan then
  onboarding work, terminate active child trees if the deadline expires, and
  close SQLite exactly once.
- Serve compiled SPA assets and safe document fallbacks without confusing API,
  encoded, dotted, traversal, missing-asset, or non-HTML paths.
- Emit bounded structured logs with sensitive-key redaction and no source,
  prompt, SARIF, diff, or local-path leakage.

#### Task 8.2 — Atomic-publication and two-successful-scan E2E proof

Use controlled public-Git-compatible source fixtures, real SQLite, an OpenGrep
fixture or real executable, and a deterministic Codex protocol fixture to prove:

1. project registration and Codex security-model onboarding;
2. first fixed-SHA scan with one issue containing multiple findings;
3. one issue triage using all first-scan findings;
4. remediation once for every new TP finding;
5. persisted but invisible FP/Uncertain issues;
6. a forced failed scan that publishes no analysis graph;
7. second successful scan containing an unchanged finding and changed-SARIF finding;
8. no issue retriage, no remediation for the reused finding, and one remediation
   for the changed finding;
9. completed-only issue access, project counts from the highest-ID completed
   scan, and null scan counts before completion;
10. default lowest-ID location, previous/next finding detail navigation, and an
    empty state for a finding without a data-flow trace;
11. the persisted detail remaining visible while its separate source endpoint
    fetches excerpts from the selected scan SHA after branch HEAD moves, including
    an isolated source-fetch failure;
12. review-only diff with the checkout unchanged.

#### Task 8.3 — Real-tool and release validation

- Add explicit preflight/smoke commands for installed Git, OpenGrep, and Codex.
- Prove one bounded OpenGrep SARIF run and one schema-valid Codex invocation with
  `gpt-6-luna` in the release environment; do not make live AI calls part of the
  deterministic default unit suite.
- Document prerequisites, Codex authentication, tool versions, environment,
  SQLite backup/reset, limits, recovery, security assumptions, and unsupported
  private/remote/multi-user operation.
- Inspect clean production artifacts and dependency tree; ensure stale outputs,
  databases, credentials, logs, prompts, and source are absent.

**Phase gate:** recovery/failure integration, full multi-scan E2E, real-tool smoke,
production server smoke, dependency inspection, and the full verification gate.

## 8. Requirement traceability

| Requirement | Implementation phases | Required evidence |
| --- | --- | --- |
| Node.js + TypeScript backend | 1, 8 | typecheck, build, production import/start smoke |
| OpenGrep scanner | 3, 5, 8 | real fixture SARIF, malformed-output and timeout tests |
| Bundled deterministic OpenGrep rules | 3, 8 | manifest/schema/hash checks, real offline `opengrep test --strict`, no-network invocation assertion |
| Codex `gpt-6-luna` analysis | 3-5, 8 | argv/protocol tests and real-tool schema-valid smoke |
| Medium -> one low-effort retry -> fail | 3-5 | retry matrix for security model, triage, remediation |
| Public GitHub and local single-user boundary | 1, 3, 8 | URL rejection matrix and loopback config tests |
| Durable project/scan queues and stages | 2, 4-5, 8 | stage-order, restart, polling, shutdown tests |
| Failed project onboarding retry | 2, 4, 6-8 | exact-schema migration, failed-only CAS, API conflict, and UI polling-resume tests |
| Fixed scan commit SHA | 3, 5, 8 | branch-advance and recovery regression |
| Multiple scans may target the same SHA | 5, 8 | repeated-SHA two-scan regression |
| Project security model generated by AI | 1, 3-4 | prompt fixture, strict output validation, persistence test |
| Issue identity `(project, fingerprint)` | 1-2, 5 | uniqueness and two-scan identity tests |
| Fingerprint is the stripped OpenGrep `matchBasedId/v1` base | 1, 3, 5 | manifest-owned postprocessor, raw/stripped format rejection, multi-finding grouping, and golden SARIF tests |
| Finding identity `(issue, SARIF hash)` | 1-3, 5 | canonicalization goldens and dedup matrix |
| Same finding registered in multiple scans | 2, 5 | `SCAN_FINDING` uniqueness/reuse tests |
| First-seen issue triage using all findings | 1-2, 5 | multi-finding first-scan invocation assertion |
| No retriage on later scans | 5, 8 | TP/FP/Uncertain two-scan spy assertions |
| Reachability/severity separation | 1, 3, 5 | TP/FP/Uncertain schema and prompt tests |
| Remediation once per new TP finding | 2-5, 8 | unchanged/changed SARIF, isolated-workspace, and outcome/workspace matrix |
| Remediation is review-only | 1, 3, 5, 7-8 | metadata-only provider schema, application-derived diff, canonical checkout unchanged, cleanup, and diff UI tests |
| Failed scans publish no analysis graph | 2, 5, 8 | failure-before-commit and later-new regression |
| FP/Uncertain persisted but hidden | 2, 5-8 | store-versus-API/UI black-box assertions |
| No public verdict field | 1, 6-8 | shared API schema and response scan |
| No `Ignored` status | 1, 5-8 | contract rejection and public projection tests |
| New/open, counts, and filters | 5-7 | two-scan API/UI workflow |
| Project counts use highest-ID completed scan or `0/0` | 2, 6-8 | projection and UI zero/latest tests |
| Non-completed scan counts are null/`—` | 1-2, 6-8 | stage-dependent API and UI projection tests |
| Issue resources require completed scan | 1, 6-8 | `409` API and disabled-navigation tests |
| Lowest-ID default finding | 2, 5-7 | ordering, list-location, and detail-default tests |
| Previous/next finding navigation | 6-8 | API boundary and rendered interaction tests |
| Data-flow trace is optional | 1, 3, 6-8 | absent/present trace contract, API, and UI tests |
| Source has a separate exact-SHA endpoint | 1, 3, 6-8 | branch-advance, bounded-excerpt, isolated-failure tests |
| Complete five-screen workflow | 6-8 | UI black-box and E2E proof |

## 9. Verification gate after every task

Run focused tests first, then the full gate before declaring a task complete:

```bash
npm ci
npm run typecheck
npm run lint
npm test
npm run build
git diff --check
```

API/Supertest tests may require permission to bind an ephemeral loopback socket.
Third-party Rollup annotation notices may be documented if non-fatal; application
warnings, skipped required tests, schema-invalid fixtures, or unexplained tool
failures are not acceptable.

At each phase gate, inspect the actual diff against the traceability rows, run
the phase's failure/recovery cases, and review hostile-input and ownership
boundaries before beginning dependent work.
