# Implementation Progress

## Status legend

- `pending` — not started
- `in progress` — implementation or review is active
- `implemented, awaiting review` — code and local gate pass, but independent/orchestrator approval is pending
- `verified` — implementation, tests, independent review, and orchestrator gate passed
- `blocked` — an external decision or dependency prevents progress

## Active remediation-workspace correction

The current implementation replaces the earlier provider-authored remediation
diff contract. Security modeling retains the verified zero-tool runner. Triage
uses the Codex 0.172 native inspection tools in a literal read-only exact-SHA
checkout, while remediation uses those tools plus `functions.apply_patch` in a
fresh disposable exact-SHA workspace for each medium/low attempt. Remediation
returns metadata only; the application derives the Git diff. The canonical
scan checkout remains immutable. Cleanup is
attempted for every disposable workspace; any cleanup failure is terminal, and
a later serial operation may best-effort scavenge only an intact marked orphan.

Implementation and verification are complete: typecheck and zero-warning lint
passed; the controlled UI matrix and real-Git/SQLite multi-scan E2E passed; the
full suite passed with 27 files / 537 tests; production build, artifact
inspection, whitespace checks, and the real OpenGrep matrix smoke passed.
Installed Codex 0.172 passed the exact zero/read-only/workspace-write preflight,
and the live `gpt-6-luna` security-model smoke returned schema-valid output.
This correction
supersedes the historical remediation-specific zero-tool and provider-authored
diff-validation statements below; those entries remain as the audit trail of
the previously verified implementation.

## Phase dashboard

| Phase | Status | Evidence |
| --- | --- | --- |
| 1. Foundation and executable contracts | verified | Canonical shared contracts, configuration, ports, normalization, minimal server/client skeleton, 50-test focused matrix, clean dependency install, typecheck, zero-warning lint, production build, built health smoke, independent review, and orchestrator gate passed. |
| 2. SQLite data layer | verified | Schema/integrity and repository/atomic-publication tasks passed executor/fix/re-review loops and the orchestrator gate: clean install, 31 schema tests, 28 repository tests, 109 total tests, typecheck, zero-warning lint, and production build. |
| 3. Hardened tool and repository adapters | verified | Exact native read-only triage and isolated native remediation/workspace boundaries pass focused and full gates. |
| 4. Durable project onboarding | verified | Canonical registration and serialized row-backed onboarding passed executor/fix/re-review loops: 22 onboarding cases plus 59 Git boundary cases, 349 total tests, real SQLite, controlled Git, a deterministic Codex protocol fixture, typecheck, zero-warning lint, production build, and whitespace checks. |
| 5. Atomic fixed-SHA scan pipeline | verified | Remediation enriches metadata with an application-generated Git diff from a disposable workspace before the unchanged atomic publication boundary. |
| 6. Strict HTTP API and public projections | verified | Tasks 6.1–6.2 passed executor/fix/re-review loops and the orchestrator gate: 5 focused service cases, 7 HTTP black-box cases, 395 total tests, typecheck, zero-warning lint, production build, and response-schema validation. |
| 7. Web UI | verified | Tasks 7.1–7.2 passed executor/fix/re-review loops and the orchestrator gate: 29 client boundary/rendered workflow cases, 424 total tests, typecheck, zero-warning lint, production build, and responsive/accessibility coverage. |
| 8. Runtime recovery, E2E, and release readiness | verified | The updated deterministic UI matrix, controlled multi-scan E2E, 537-test full suite, production build, artifact inspection, real OpenGrep smoke, and installed-Codex dual-protocol preflight pass. |

## Current Phase 1 evidence

### Implemented boundaries

- One canonical contract set: `domain.ts`, `provider-contracts.ts`, and `api-contracts.ts`.
- Positive safe integer entity IDs and a persistence port where SQLite creation will own generated project/scan IDs.
- Complete project/scan lifecycle unions and conditional SHA/error/count fields.
- AI-owned security model, verdict-dependent triage, and outcome-dependent remediation contracts.
- Scanner-agnostic normalized evidence with server-side canonical SARIF hashing.
- TP-only, completed-scan public projections, optional trace, finding navigation, and separate source response.
- Safe public GitHub URL, repository-relative path, loopback configuration, executable, timeout, and byte/count bounds.
- Minimal `GET /api/health` server and minimal React client shell.

### Review history

1. The first review rejected the legacy and greenfield contract universes coexisting. The legacy runtime/tests were removed, canonical greenfield files and minimal skeletons replaced them, SQLite-owned ID creation was made explicit, and URL/hash/completed-scan/navigation/path matrices were expanded.
2. The second review found integer-like JSON keys could be reordered by `JSON.stringify`, documentation still described the deleted legacy MVP, source responses did not enforce one primary excerpt, and the explicit negative matrix was incomplete. The executor corrected those findings and the final independent re-review approved Phase 1 with no material findings.

### Verified Phase 1 gate

The complete gate passed after the second-review changes, independent approval, and the orchestrator's clean-install verification:

- `npm ci` — passed; npm reported three dependency audit findings.
- `npm run typecheck` — passed.
- `npm run lint` — passed with zero warnings.
- Focused contract/config/normalization/ports/skeleton suite — 5 files / 50 tests passed.
- `npm test` — 5 files / 50 tests passed.
- `npm run build` — Vite client and TypeScript server builds passed.
- `git diff --check` — passed.
- Built-server smoke — `GET /api/health` returned `{"status":"ok"}` and the intentionally unimplemented root returned `404`.
- Installed OpenGrep smoke: the configured executable returned version `2.1.0`.
- Independent reviewer — approved with no material findings after two executor/fix/re-review loops.
- Orchestrator gate — repeated `npm ci`, typecheck, lint, all 50 tests, production build, and `git diff --check`; all passed.

## Phase evidence

### Phase 2 Task 2.1 — verified

- Added the seven normalized STRICT tables with global AUTOINCREMENT IDs and exact uniqueness.
- Added composite-FK/trigger ownership enforcement, immutable issue/finding/result rows, forward lifecycle and terminal-state guards, complete-graph completion checks, and failed-scan no-publication checks.
- Added database-level canonical SARIF serialization/hash checks, verdict/severity/tag agreement, outcome-shape checks, and TP-only remediation.
- Added schema version and canonical fingerprint validation, integrity/FK checks, WAL, busy timeout, disabled extensions/double-quoted literals, defensive mode, and restrictive file modes.
- Added canonical Zod row decoders for every table shape.
- Focused SQLite suite: 31 tests passed. Full gate: clean dependency install, 6 files / 81 tests, typecheck, zero-warning lint, client/server build, and `git diff --check` passed.
- The executor/reviewer loop fixed fail-open SQLite `NULL` checks, `INSERT OR REPLACE` immutability bypasses, incomplete finding registration, and unsafe database-target mode changes. Independent re-review approved the final boundary with no material findings.
- The orchestrator repeated the complete gate after approval; every check passed.

### Phase 2 Task 2.2 — verified

- Added SQLite-owned project/scan creation, exact forward lifecycle transitions, bounded failure state, and nonterminal recovery reads preserving the fixed SHA.
- Added scanner-agnostic, read-only normalized-evidence classification with metadata consistency, canonical identity deduplication, published-result reuse, configured limits, and stale-snapshot detection.
- Added one-transaction publication with exact first-seen triage coverage, per-new-finding TP remediation, failpoint rollback, reuse of known issues/findings/results, and atomic scan completion.
- Added completed-scan-only TP issue data, highest-ID project counts, nullable non-completed scan counts, ordered finding data, hidden FP/Uncertain behavior, and an injected scanner-agnostic persisted-SARIF projection boundary.
- Focused repository suite: 28 tests passed. Full gate: clean dependency install, 7 files / 109 tests, typecheck, zero-warning lint, client/server build, and `git diff --check` passed.
- Review loops closed canonical `.git` identity, raw failure leakage, false lifecycle error mapping, incomplete triage-row decoding, post-commit failure reporting, and latest-scan row-decoder bypasses. Final independent review approved with no material findings.
- The orchestrator repeated the complete clean-install gate after approval; every check passed.

All eight phases are verified. The final gate includes independent review of
the Codex protocol correction, installed CLI 0.172.0 strict/zero-tool preflight,
the schema-valid live `gpt-6-luna` smoke, and 23 files / 482 tests.

### Phase 3 Task 3.1 — verified

- Added one generic `ProcessRunnerPort` implementation that spawns an explicit
  executable and argv with `shell: false`, an absolute cwd, and only the
  caller-supplied environment.
- Added pre-spawn request and UTF-8 input validation, combined raw-byte
  stdout/stderr limits, bounded capture, safe stdin/EPIPE handling, timeout,
  AbortSignal, and ordinary nonzero-exit results for adapter protocol handling.
- Added fixed, context-free typed failures for invalid requests, unavailable
  processes, timeout, abort, output overflow, and signal termination. Failure
  messages and stacks contain no command, argv, cwd, stdin, environment, output,
  raw child error, credential, or local-path data.
- Added graceful-then-forced POSIX process-group termination and shell-free
  Windows task-tree termination; failure settles only after the direct child is
  reaped and forced descendant cleanup has run.
- Focused process suite: 31 tests cover stdin/stdout/stderr/nonzero exits,
  UTF-8 byte boundaries, overflow, start failure, pre/mid abort, timeout and
  settlement races, abnormal signal exit, sanitized non-leakage, environment
  isolation, explicit minimal `PATH`, literal shell metacharacters, cwd,
  backpressure/EPIPE, hostile `AbortSignal` property overrides with process
  reaping proof, a real TERM-resistant grandchild, and Linux PID-reuse-safe
  process-exit observation.
- Independent review found and closed a hostile `AbortSignal` raw-error/orphan
  process path. Native `AbortSignal`/`EventTarget` intrinsics now enforce the
  brand and listener boundary, with regression proof for hostile property
  overrides, sanitized failures, termination, reaping, and listener cleanup.
- The first orchestrator gate exposed a timing-dependent output-limit/abort
  test. Its replacement uses a POSIX termination acknowledgement plus live
  listener assertions, retained-first-failure proof, PID-exit proof, and 20/20
  stress repetitions; the same reviewer approved the corrected test.
- The output-limit/abort first-failure race uses child-to-test termination
  acknowledgement rather than timing assumptions. The POSIX-only regression
  verifies one live abort listener after `SIGTERM`, aborts during the grace
  window, then verifies listener cleanup and process exit; its targeted stress
  run passed 20/20 before the final clean gate.
- A later Git-heavy cross-suite run exposed that test-only `kill(pid, 0)` could
  mistake a reused PID for the original fixture process. Linux exit assertions
  now compare `/proc/<pid>/stat` starttime (parsed after the final `)`) and treat
  a missing PID or changed starttime as the original process having exited;
  other platforms retain the portable probe. The focused 31-case suite and the
  complete 9-file / 179-test clean gate both passed under concurrent real-Git
  child-process churn, together with typecheck, zero-warning lint, production
  build, and whitespace checks.

### Phase 3 Task 3.2 — verified

- Added canonical public-GitHub URL handling and strict default-HEAD parsing;
  credentials, ports, query/fragment data, encoded separators, extra segments,
  malformed/ambiguous Git output, and non-lowercase SHAs are rejected before
  domain use.
- URL validation is anchored against raw input before normalization, so
  backslashes, dot segments, empty query/fragment suffixes, and normalized-away
  extra segments cannot become an accepted canonical repository. Scheme and
  host case folding is ASCII-only; Unicode case confusables are rejected before
  any process call.
- Added a shell-free Git boundary with an application-owned temporary HOME,
  explicit environment, disabled system/global config, prompts, credential
  helpers, hooks, external/file protocols, redirects, LFS smudging, submodules,
  and repository-controlled filters.
- Exact persisted SHAs are fetched and verified independently of branch HEAD.
  A required `blob:none` partial fetch acquires only commit/tree metadata; any
  server filter warning fails closed. The complete fixed tree is inspected for
  safe regular modes, paths, case identity, and file count before blob hydration.
  Metadata and hydrated object storage have a separate configured acceptance
  bound. Every fetch starts filesystem notifications plus a 2 ms polling
  fallback before process execution and aborts the shared runner/process tree
  at the first observed breach. A final measurement closes the normal-exit
  race. This is not a byte-perfect filesystem quota: one write chunk and the
  termination interval can transiently overshoot the cap, and the entire
  application-owned temporary root is then removed.
- After tree acceptance, at most 64 adaptive `blob:limit=T` rounds use
  `T=floor(remainingBytes/unknownPaths)+1`. A compliant server therefore cannot
  hydrate more uncompressed source than the remaining budget.
  `GIT_NO_LAZY_FETCH=1` batch inspection measures only already-filtered local
  blobs; a no-progress round proves the unknown blobs cannot fit and fails
  without downloading them. Checkout also disables lazy fetching.
- Materialized bytes must
  reproduce both the declared size and Git blob object ID, so repository
  attribute transformations cannot alter exact-commit source. Symlinks, gitlinks,
  special modes, hostile names, and tree/materialization disagreements fail.
- Materialized roots are owned by one adapter instance, read-only, and tracked
  by immutable path/size/digest metadata. Every later source read revalidates
  checkout identity, real path, regular-file status, size, and digest without
  following symlinks. Cleanup is idempotent and sanitized on every outcome.
- Repository-model context is deterministic bounded JSON over regular UTF-8
  text files; binary/invalid-UTF-8 files are omitted, and onboarding fails when
  the complete accepted text source cannot fit rather than truncating it.
  Finding context/source responses contain
  only bounded excerpts for the primary and optional trace locations, with
  exact-location deduplication, path/line/column validation, 41-line windows,
  line limits, and no checkout paths.
- Current focused adapter suite: 59 fake-runner and real local-Git cases cover raw URL and
  output corpora, locked argv/environment, failure sanitization, abort/cleanup,
  two-commit exact-SHA behavior, symlink/gitlink/control/case-conflict trees,
  required/unsupported filters, a deterministic slow-writer abort, caller-abort
  precedence, a real 10,000-entry tree interrupted before its complete metadata
  pack is stored, oversized tree output, 2 MB incompressible
  and highly-compressible blob non-hydration under a 1 KiB budget, varied-size
  rounds, duplicate-OID path accounting, declared limits, hook/filter
  non-execution, attribute-transform rejection, text/binary/UTF-8 inventory,
  deterministic complete-source rejection, primary/trace excerpts, line/column bounds,
  digest mutation, symlink replacement, overlapping same-owner generations,
  stale-handle isolation, exact-owner recovery scavenging,
  linear many-file serialization with exact escaped/non-ASCII UTF-8 accounting,
  and cleanup.
- The post-fix combined local gate passed: clean `npm ci` (three reported
  dependency audit findings), typecheck, zero-warning lint, 9 files / 196
  tests, production client/server build, `git diff --check`, and untracked-file
  whitespace checks.
- Independent review found and closed raw-URL normalization/folding bypasses and
  pre-limit Git object-store growth. Re-review approved the ASCII-only grammar,
  filtered adaptive hydration, in-flight fetch watchdog, caller/limit cause
  separation, exact-SHA checks, cleanup behavior, and honest transient-overshoot
  documentation with no remaining material findings.
- The orchestrator repeated the clean install and complete 196-test gate after
  approval; typecheck, zero-warning lint, production build, and whitespace
  checks all passed.

Tasks 3.3 and 3.4 implementations are independently verified, completing the
planned Phase 3 task work. At that checkpoint the positive real-tool phase gate
was blocked by the former Codex protocol, and no adapter was composed into the
runtime. The later protocol correction and current status are recorded below.

### Phase 3 Task 3.3 — verified

- Added an application-owned JSON-compatible YAML ruleset for JavaScript and
  TypeScript with honest manifest coverage for direct dynamic evaluation
  (`CWE-95`) and request-data-to-shell-command taint flows (`CWE-78`). Each rule
  has a stable unique ID, one CWE, short description, and message; the taint
  rule produces real code flows while the eval rule exercises the no-trace case.
- Added a versioned manifest that locks every rule, rule test, and ignore file
  by SHA-256. Runtime verification rejects missing, extra, changed, duplicate,
  symlinked, non-regular, or semantically invalid assets. The production build
  copies only manifest-declared assets and verifies the copied hashes and exact
  file set.
- Added OpenGrep `>=2.1.0 <3.0.0` readiness and scan execution through the shared
  process runner with a temporary isolated home, explicit local configuration,
  cleared `OPENGREP_RULES`/`SEMGREP_RULES`, and bounded jobs/time/memory/output,
  disabled Git ignores, repository ignore/config discovery, inline suppression,
  and autofix. Repository rules, `.gitignore`, `.semgrepignore`, and `nosem`
  cannot alter or suppress the controlled scan.
- Disabled OpenGrep's silent per-target size filter with
  `--max-target-bytes 0` after the Git boundary has accepted and bounded the
  complete checkout. A real source file larger than 1 MB containing a finding
  proves accepted targets are scanned rather than omitted as successful zero
  results; later scanner resource/protocol failures fail the complete scan.
- Added strict one-document SARIF 2.1.0 validation for successful run/tool/rule/
  result relations, exact `matchBasedId/v1`, bundled descriptor metadata, safe
  repository-relative primary and code-flow locations, bounded regions, and
  same-fingerprint metadata agreement. Scan-global noise and snippets are
  removed; each result becomes minimal canonical per-finding SARIF plus a
  scanner-agnostic primary location and deterministic optional trace, sorted by
  fingerprint and SARIF hash.
- The focused suite has 60 cases covering manifest tamper/missing/extra/symlink
  and semantic failures; exact fake-runner argv/environment; version, nonzero,
  timeout, output, abort, and malformed protocol failures; descriptor/index/ID,
  fingerprint, URI, region, code-flow, metadata-conflict, count/byte bounds, and
  canonical hash/order vectors; real rule tests; zero/no-trace/traced scans;
  repository suppression/config resistance; and large-target completeness.
- The clean local gate passed: `npm ci` (three reported dependency audit
  findings), typecheck, zero-warning lint, 10 files / 256 tests, production
  client/server build, exact built-ruleset verification, built-adapter readiness
  against OpenGrep 2.1.0, and `git diff --check`.
- Independent review rejected the first version's silent 1 MB per-target skip,
  machine-specific real-tool path, and stale literal `validate` requirement.
  The executor disabled per-target omission, added a real large-file regression,
  made required tool discovery portable, and aligned the plan with the offline
  readiness contract. The same reviewer approved all fixes with no remaining
  material findings; the final focused suite passed 60/60.
- OpenGrep 2.1.0 `validate` cannot be part of an offline readiness boundary: it
  unconditionally downloads `p/semgrep-rule-lints`, an upstream limitation
  tracked as opengrep/opengrep#65. Readiness instead combines stricter local
  application manifest/rule validation with real offline `opengrep test
  --strict`; it never opens a rules-registry network path.

### Phase 3 Task 3.4 — verified

- Added one bounded Codex JSON runner and three port-compatible adapters for
  project security modeling, issue triage, and finding remediation. Prompt
  construction copies the exact static system and user templates from
  `DATA-LAYER.md`; the static prompt is a distinct developer instruction while
  project/model/SARIF/source/triage values are supplied as the stdin user message
  and never as argv or checkout files.
- Pinned every analysis to `gpt-6-luna`, initial `medium` effort, and exactly one
  `low` retry for process, nonzero, output, JSON, schema, or semantic failure.
  Abort is terminal, invalid input starts no process, and a second failure is a
  context-free error with no fallback verdict or remediation outcome.
- Added a strict bounded JSON parser that rejects fences, trailing content,
  duplicate object keys, invalid numeric/string forms, excessive depth/nodes,
  and prototype mutation before the shared strict Zod contract is evaluated.
- Runs use a fresh mode-0700 canonical temporary directory, empty workspace,
  explicit environment, read-only sandbox, approval `never`, ephemeral/no-daemon
  execution, empty MCP configuration, an application-owned restricted model
  catalog, and explicit disabling of authority-bearing features. The catalog
  disables shell, patch, search, node-REPL, multi-agent, and experimental tools.
  A bounded regular
  `auth.json` is copied into an auth-only temporary Codex home; user config,
  rules, skills, plugins, sessions, caches, and other assets are not copied. All
  temporary data is removed on every outcome.
- Added a mandatory strict-config validation plus `debug prompt-input`
  acceptance oracle inside every medium
  and low attempt, immediately before the model process and on that attempt's
  same auth/config home. It requires exactly one configured developer block and
  one exact sentinel user block, with zero tool declarations and no extra
  fields/content. Public readiness probes separately and is never cached as
  later authorization. Feature-disable argv is defense in depth, not the
  authority proof. The installed Codex CLI 0.172.0 now passes this exact
  fail-closed non-model preflight; the prior unsupported `[tools]
  disable_defaults` config has been removed.
- Replaced generated union schemas with three explicit transport JSON Schemas
  in the Structured Outputs subset: strict root objects, every object property
  required, and no `not`, root union, or unsupported conditional keyword.
  Nullable branch-only wire fields are normalized and then validated against
  the exact canonical strict Zod union, retaining the domain contract.
- Added semantic acceptance after schema validation: triage evidence and relevant
  code must reference lines in supplied source excerpts; impact tags must be
  unique tags from the supplied project model. Generated/uncertain remediation
  diffs must have coherent file/hunk counts, reproduce supplied context/removal
  lines, use monotonic non-overlapping old/new ranges with consistent offsets,
  touch only supplied files, and agree with unique supplied changed locations.
  Manual-required output remains a valid no-patch outcome.
- The 70-case focused suite covers strict JSON corpora, all three transport
  schema subset checks, exact prompt roles/schema/argv/environment, model-visible
  tool/context rejection (including absent/duplicate/extra-field/extra-content
  oracle cases), per-attempt snapshot re-probing, auth symlink/dangling/size/
  read/type/mode/isolation cleanup, prompt injection data, medium/low retry branches,
  double failure, process/output/schema/semantic failures, abort, bounds,
  sanitized path/secret non-leakage, unsupported locations/tags/diffs, hunk
  overlap/reversal/offset and zero-count hunk cases, branch shapes, cleanup, a real process-tree
  fake Codex executable, strict-config rejection, and a positive exact-zero-tool
  installed-CLI 0.172.0 check without a live model request.
- The repeated post-fix clean gate passed: `npm ci` (three reported dependency
  audit findings), typecheck, zero-warning lint, 68 focused tests, 11 files /
  324 tests, production client/server build, and copied OpenGrep assets.
  `git diff --check` and untracked Codex-source whitespace checks also passed.
- The first independent review rejected generated union schemas, feature-disable
  flags as insufficient zero-tool proof, incomplete multi-hunk validation, and
  a vacuous real-CLI assertion. The executor added explicit transport schemas,
  model-input introspection, strict hunk ordering/offset checks, and classified
  real-protocol evidence.
- The earlier follow-up review required an exact three-item oracle, removal of lifetime
  readiness caching, one same-home probe per medium/low attempt, concrete
  forbidden-tool evidence, and fail-closed auth-file handling. The executor
  added the adversarial oracle/auth/diff matrix and repeated the full gate. The
  final independent re-review approved the Task 3.4 implementation with no
  remaining material findings, completing that implementation/review loop. The
  current two-message restricted-catalog correction supersedes the former empty
  tool-declaration shape and passed independent re-review without material findings.
- The installed CLI now satisfies the strict-config and exact zero-tool
  readiness gate. The release-environment schema-valid `gpt-6-luna` smoke also
  passed through the production script.
- Current correction evidence: typecheck, zero-warning lint, 70 focused Codex
  cases, 25 onboarding cases, the controlled real-process retry case, installed
  0.172.0 strict/zero-tool preflight, production build, and the controlled
  multi-scan E2E all pass. The complete suite is 23 files / 482 tests. The
  final external live smoke passed with two returned security-model domains.
- The reviewer found no material issues and independently repeated typecheck,
  zero-warning lint, focused tests, production build, and installed-Codex
  preflight. The production live smoke exited zero with
  `{"status":"ok","tool":"codex","model":"gpt-6-luna","proof":"schema_valid_security_model","domainCount":2}`.

### Phase 4 — verified

- Added a project service that strict-validates and trims the project name,
  canonicalizes the public GitHub URL through the shared request contract,
  persists the queued row before notifying the worker, maps duplicate URLs to a
  context-free conflict, and returns the immediately pollable project resource.
  An in-memory notification failure cannot undo or ambiguously reject an
  already durable registration; startup recovery still sees the row.
- Added one serialized onboarding worker whose queue is exclusively the ordered
  set of nonterminal SQLite project rows. It is wake-up-race safe, supports
  idempotent start, explicit drain and aborting stop, enforces a whole-job
  deadline, and never processes two project analyses concurrently.
- Implemented the exact durable lifecycle `queued -> downloading ->
  identifying_security_model -> saving -> completed`. Downloading resolves and
  materializes a public repository commit; recovery from downloading or
  identifying rebuilds the bounded input, while recovery from saving reuses the
  already persisted validated model without another provider call.
- Repository-model input is canonical, path-sorted JSON over allowed regular
  UTF-8 files. The Git boundary and worker now reject an input that cannot hold
  the complete accepted text source; truncation, duplicate/out-of-order paths,
  excessive files/bytes, and noncanonical shapes fail before analysis.
- Every Git resolve/materialize call has a unique generation beneath its
  validated durable owner key (`projectId` or future `scanId`) and a strict
  owner/phase/generation marker. Handle cleanup removes only that exact
  generation; overlapping requests for one scan do not collide, and a stale
  handle cannot delete a newer sibling. Explicit recovery scavenging enumerates
  and removes only strictly marker-valid generations for one owner, leaving all
  other owners untouched. Repository-source byte accounting is linear and exact
  across envelope, commas, JSON escaping, and non-ASCII UTF-8; the full document
  is serialized once after the bound is proven.
- The validated security model is persisted with the saving transition before
  checkout cleanup. The onboarding worker performs owner scavenging at its safe
  exclusive pre-job recovery boundary; after acquisition it makes one bounded
  cleanup attempt for only that handle's generation. Completion happens only
  after required cleanup is proven. A non-settling cleanup cannot block drain or
  stop, the original processing failure remains authoritative if cleanup also
  fails, and later startup scavenging retries exact-owner leftovers.
  Every terminal error remains one fixed repository/tool/timeout/output/
  interrupted/internal reason; raw source, provider errors, credentials, and
  local paths do not escape.
- The 22-case focused suite covers canonical registration, duplicate/invalid
  input, persistence-before-notification, immediate polling, notification
  failure durability, exact stage order, two-job serialization, hostile source
  instructions, recovery at every persisted boundary, no duplicate analysis
  from saving, wake-up races, stop/restart, whole-job timeout, provider failure
  classification, both Codex retry outcomes, source bounds/canonicality/
  truncation rejection, one-attempt cleanup, cleanup-deadline/non-settling
  behavior, preserved primary failure classification, terminal scavenging, and
  controlled real-Git plus real-SQLite onboarding integrations. The real crash
  regression leaves a checkout after saving, restarts with a new adapter, proves
  no second AI call, removes the exact stale tree, and only then completes.
- The first independent review rejected unowned crash leftovers, unbounded and
  duplicate cleanup, failure masking, and quadratic source serialization. Those
  findings were corrected before re-review. The executor's post-fix clean gate
  passed: `npm ci` (three reported dependency audit findings), typecheck,
  zero-warning lint, 12 files / 348 tests, production client/server build,
  copied OpenGrep assets, and whitespace checks.
- Re-review then found that one deterministic path per durable owner would block
  overlapping completed-scan source requests and let stale handles target newer
  work. Owner and active generation are now separate, normal preparation never
  scavenges siblings, handle cleanup is generation-exact, and broad owner
  scavenging is reserved for the serialized worker's recovery boundary. The
  same-scan overlap regression proves distinct paths/inodes, sibling survival,
  stale-handle safety, and owner-isolated scavenging. The correction's clean
  gate passed: `npm ci` (three reported dependency audit findings), typecheck,
  zero-warning lint, 12 files / 348 tests, production client/server build,
  copied OpenGrep assets, and whitespace checks. One unrelated process-fixture
  PID observation flaked on the first full run; its focused rerun and the
  complete repeated 348-test run both passed.
- The final marker-safety review found that `prepareWorkspace` assigned its
  predicted path before `mkdir`, so an `EEXIST` catch could recursively remove a
  pre-existing candidate it never owned. Preparation now tracks successful
  directory and marker creation separately and only cleans a generation whose
  `mkdir` succeeded in that invocation. The deterministic `EEXIST` regression
  proves planted contents, a sibling generation, and another owner all survive
  with a sanitized error and no process start. The final clean gate passed:
  `npm ci` (three reported dependency audit findings), typecheck, zero-warning
  lint, 12 files / 349 tests, production client/server build, copied OpenGrep
  assets, and whitespace checks.
- Final independent re-review approved the complete Phase 4 boundary after all
  three fix cycles. The final focused evidence is 81 cases: 22 project-service/
  onboarding-worker cases and 59 Git source-boundary cases. The Phase 4 gate
  exercises real SQLite and controlled Git while using the deterministic Codex
  protocol fixture required by the then-blocked Phase 3 policy.
- At the Phase 4 gate the worker and service were not yet composed into the runtime or HTTP API, and
  deterministic Codex-port tests did not substitute for the later real-tool
  gate.

### Phase 5 — verified

- Added a strict scan service that accepts only completed projects, persists the
  queued SQLite row before notification, returns an immediately pollable scan
  resource, and preserves accepted work when an in-memory notification fails.
- Added one serialized SQLite-row-backed scan worker with the exact durable
  lifecycle from `queued` through `saving` and atomic `completed`, fixed failure
  reasons, whole-job deadline, wake-up-race-safe start/drain/stop behavior, and
  startup recovery that skips terminal rows.
- Downloading resolves and persists one lowercase commit SHA. Every later stage
  and every recovery materializes that persisted SHA without consulting a moved
  branch head. Scanner evidence and all generated analysis remain in one bounded
  local bundle and OpenGrep runs exactly once per job attempt.
- Durable scan processing and completed-scan source projection have distinct
  Git workspace owner scopes even for the same scan ID. Worker recovery and
  terminal scavenging can remove only `scan_processing` generations, while
  future source endpoints use `scan_source`; unique generations still isolate
  overlapping readers within that source scope.
- Read-only classification groups, orders, deduplicates, and checks normalized
  evidence against the published graph. New issues are triaged serially once
  using all first-seen SARIF while native Codex inspects the exact-SHA checkout
  in a literal read-only sandbox; known TP, FP, and Uncertain issues are never
  retriaged. Only new TP findings are remediated in fresh disposable exact-SHA
  workspaces, while all three remediation outcomes complete successfully and no
  captured diff is applied to the canonical checkout.
- Exact checkout-handle cleanup must succeed before publication. The existing
  repository boundary then reclassifies and publishes issues, findings,
  registrations, triage, remediation, and completion in one transaction.
  Recovery discards any lost local bundle and rebuilds it from the durable SHA;
  classification conflicts or processing/publication failures fail only the
  scan and publish no graph.
- Hostile normalized evidence has a dedicated typed store-boundary error for
  limits, shape/hash failures, batch conflicts, and immutable metadata
  disagreement. The worker maps only that error to invalid output; malformed
  persisted graph rows remain internal failures.
- The 28-case focused real-SQLite suite covers durable creation, exact stage and
  call order, zero findings, multi-finding first-seen triage, deduplication,
  later reused/changed/new evidence, repeated same-SHA scans, hidden FP and
  Uncertain reuse, all remediation outcomes, scanner/triage/remediation
  failures, recovery from every nonterminal stage, branch movement, rollback at
  every publication step, failed-evidence reuse, cleanup failure, analysis and
  cleanup deadlines, aggregate prompt rejection, wake-up races, serialization,
  stop/restart, processing/source workspace isolation, hostile-evidence versus
  graph-corruption classification, post-commit acknowledgement loss, one exact
  end-to-end event order, and terminal workspace scavenging. The current
  repository suite is 13 files / 379 tests. The clean review-fix executor gate
  passed: `npm ci` (three
  reported dependency audit findings), typecheck, zero-warning lint, all tests,
  production client/server build with copied OpenGrep assets, and whitespace
  checks.
- Runtime composition and HTTP exposure were deferred to Phase 6/8 work. At the
  Phase 5 checkpoint, deterministic analyzer ports did not bypass the pending
  installed-Codex positive gate.
- Independent re-review approved the processing/source workspace isolation,
  hostile-evidence classification, true post-commit recovery proof, complete
  call-order oracle, and synchronized repository documentation. The
  orchestrator repeated the clean full gate after approval.

### Phase 6 — verified

- Replaced the public project shape with a lifecycle-only projection; the AI
  security model remains internal and no provider verdict/output is present in
  any project, scan, issue, detail, source, or error response.
- Added strict shared route, body, repeated-filter-query, response, and error
  contracts. Numeric path IDs reject ambiguous encodings, unknown body/query
  fields are rejected, and status/severity/impact-tag filters compose while
  preserving unfiltered selected-scan counts and available tags.
- Added completed-scan TP-only issue services with deterministic semantic
  severity ordering, lowest-ID default finding, explicit finding selection,
  ascending previous/next navigation, and concrete empty trace arrays.
- Added an ownership-gated internal source projection that reconstructs
  validated normalized evidence plus the public repository URL and persisted
  scan SHA. The separate source service materializes only that exact SHA in the
  `scan_source` scope, validates an excerpt for every unique primary/trace
  location, restores trace kinds after deduplication, and cleans only its own
  acquired checkout handle. An aborted source materialization removes its exact
  marker-validated generation with a fresh signal while leaving overlapping
  same-scan source generations untouched.
- Added dependency-injected Express routes for health, project list/create/
  detail, scan list/create/detail, visible issue list/detail, and selected
  finding source. Durable creates return `202`; all API responses use
  `Cache-Control: no-store`; non-completed issue resources consistently return
  bounded `409 scan_not_completed`; malformed JSON/media/charset/size/params/
  queries/routes/methods and internal failures never fall through to Express
  HTML, stacks, paths, prompts, or tool errors.
- Five focused service cases and seven HTTP black-box cases cover combined
  filters, navigation boundaries, empty/present trace, exact-SHA/no-HEAD source,
  handle cleanup, detail/source failure isolation, ownership/hidden-result
  absence, strict requests, bounded errors, headers, and shared response-schema
  validation, normal-response listener cleanup, and response-side client
  disconnect cancellation. Real-SQLite repository coverage now also proves
  semantic severity order, full source-evidence projection, hidden and
  cross-owner source absence, and that a later non-completed scan cannot
  displace the highest-ID completed project counts. Controlled source coverage
  proves that an advanced HEAD is ignored in favor of old persisted-SHA content.
- The clean executor gate passed: `npm ci` (the known three dependency audit
  findings), typecheck, zero-warning lint, 15 files / 395 tests, production
  client/server build with copied OpenGrep assets, and whitespace checks.
- Runtime dependency composition was deferred to Phase 8. The complete UI was
  the independently verified Phase 7 surface while the then-pending Phase 3
  installed-Codex gate remained separate.
- Independent re-review approved strict public redaction and ownership, TP-only
  completed-scan projections, exact persisted-SHA source retrieval, targeted
  abort cleanup under overlapping source readers, response-disconnect
  cancellation, and the hidden-result source matrix. The orchestrator repeated
  the clean full gate after approval.

### Phase 7 — verified

- Replaced the shell with routed Projects, Register, Scans, Issues, and selected-
  finding Detail screens driven only by the Phase 6 contracts. The same-origin
  client validates every success and error body with shared Zod schemas and
  forwards React Query cancellation signals.
- Project and scan polling runs only while relevant lifecycle rows are
  nonterminal. Project cards use API-provided highest-completed counts; scan rows
  render numeric counts only for completed scans and literal `—` otherwise.
  Registration and scan mutations disable repeat submission, and issue links and
  scan creation remain completion-gated with explanatory text.
- Status, severity, and impact-tag filters plus selected finding IDs use the URL
  as their source of truth, support direct/history navigation, and canonicalize
  duplicate values. The default lowest-ID finding is replaced into a shareable
  explicit URL without a detail-loading flash.
- Detail renders every public triage field, primary location, optional trace,
  exact empty-trace state, and all generated/uncertain/manual remediation fields
  without a verdict. Finding changes replace the entire below-header view.
- Source begins only after validated persisted detail, keys by the selected
  finding, rejects response ID/SHA disagreement, aborts stale requests, and never
  retains previous-finding source. Loading and failure remain isolated to the
  source panel while persisted issue, trace, and remediation stay visible.
- The review-only diff dialog has an accessible name, modal semantics, initial
  focus, forward/reverse focus trapping, Escape close, and opener-focus restore.
  Logical DOM order remains issue, trace, source, remediation; narrow layouts,
  long paths/source/diffs, visible focus, non-color lifecycle text, and reduced
  motion are covered explicitly.
- Twenty-nine API-client and rendered workflow cases cover loading/error/empty
  states, durable registration gating, project/scan polling stop, `0/0`,
  numeric/null counts, completed-only navigation, composed URL filters/history,
  default and explicit finding traversal, full detail refresh, empty/present
  trace, source loading/failure/mismatch/race isolation, every remediation
  outcome, diff focus behavior, request/response ownership binding, media and
  abort boundaries, settled-finding focus, response validation, and responsive
  structural order. The clean review-fix executor gate passed: `npm ci` (the
  known three audit findings), typecheck, zero-warning lint, 17 files / 424
  tests, production client/server build, and whitespace checks.
- Runtime API/tool/database composition and production client serving were
  deferred to Phase 8; the then-pending installed-Codex gate remained separate.
- Independent re-review approved strict media and request/response identity
  binding, preserved cancellation, URL/focus behavior, whole-finding refresh,
  all screen states, conditional remediation, dialog accessibility, responsive
  structure, and synchronized documentation. The orchestrator repeated the
  clean full gate after approval.

### Phase 8 Task 8.1 — verified

- Added production composition for one SQLite repository, hardened process/Git/
  OpenGrep/Codex adapters, onboarding and scan workers, services, API, and the
  compiled client. Immutable rules and the complete referenced client bundle
  are validated before SQLite or loopback HTTP becomes reachable.
- Worker readiness now separates initial scavenging/durable queue discovery
  from job completion. Startup waits for onboarding recovery initialization,
  then scan recovery initialization, and only then listens; persisted scan jobs
  continue to use their existing fixed-SHA recovery behavior.
- Added reverse startup rollback, early signal registration, an abortable owned
  loopback listener, one bounded/idempotent shutdown, accepted-request drain,
  strict scan-then-onboarding stop order, synchronous deadline persistence
  fences, child-operation abort, and exactly-once SQLite close initiation.
- Added strict projection of the exact canonical per-finding OpenGrep SARIF
  stored by the scanner adapter. Shape changes or internal tool/rule/result/
  fingerprint/location/trace mismatches fail closed without consulting a live scanner.
- Added preloaded non-symlink production assets, exact immutable asset serving,
  and an explicit HTML-navigation allowlist. API, encoded, backslash, dotted,
  traversal, double-slash, missing-asset, and non-HTML requests cannot receive
  the SPA document.
- Added bounded single-line JSON operational logs with a fixed field allowlist,
  reserved canonical envelope, and failure isolation. Arbitrary errors,
  messages, configuration, paths, source, prompts, SARIF, diffs, commands, and
  circular or oversized values are not serialized.
- Focused coverage includes every startup rollback stage, readiness/list
  failures, post-deadline persistence fencing, hard shutdown bounds, signal
  idempotency, actual loopback/request drain, static routing/index references,
  hostile logging, and strict persisted-SARIF mutations. A built-artifact smoke
  command exercises the compiled server/client/rules with real SQLite without
  claiming live Git/OpenGrep/Codex readiness.
- The clean executor gate passed after `npm ci`: typecheck, zero-warning lint,
  22 files / 479 tests, production client/server/rules build, real-SQLite
  production runtime smoke, and whitespace checks. Independent review approved
  the complete startup, shutdown, static, logging, and projection boundaries.

### Phase 8 Tasks 8.2–8.3 — verified

- Added one controlled three-scan E2E that materializes the inert versioned
  test project into a real two-commit Git repository, maps only its canonical
  public-GitHub fixture URL to a local bare remote, and otherwise uses the real
  Git adapter, SQLite repository, onboarding/scan workers, services, HTTP API,
  and separate exact-SHA source service.
- All three Codex adapters run through `CodexJsonRunner`, `NodeProcessRunner`,
  and an explicitly fictitious protocol-compatible executable. Captured argv
  and stdin prove `gpt-6-luna`, medium effort, one security-model request, one
  first-seen TP triage containing both first-scan SARIF documents, three total
  issue triages, two first-scan remediations, and exactly one later remediation.
  This deterministic executable is not a live-model acceptance result.
- The E2E proves persisted-but-hidden FP/Uncertain issues, a failed middle scan
  with an unchanged analysis graph, reuse of the unchanged TP finding, one new
  changed-SARIF finding, no issue retriage, completed-only list/detail/source,
  null non-completed counts, highest-completed project counts, lowest-ID default
  and navigation order, empty optional trace, and public responses without a
  verdict.
- After branch HEAD advances, scan-one source is loaded from its original SHA
  without resolving HEAD. A forced source-only failure returns a bounded 503
  while persisted detail remains available. SHA-256 snapshots of all three
  actual scan-processing checkout trees are identical at materialization and
  immediately before cleanup, proving review-only diffs were never applied.
- Added explicit Git/OpenGrep/Codex preflight and smoke commands, strict
  production artifact and dependency-tree inspection, an inert manifest-free
  `test-project/`, and `RELEASE.md` covering prerequisites, authentication,
  versions, environment, limits, SQLite-safe backup/reset, recovery, security,
  and unsupported private/remote/multi-user modes.
- Executor verification passed after a clean install: typecheck, zero-warning
  lint, 23 files / 480 tests, production client/server/rules build, artifact
  inspection, production dependency inspection, real Git 2.53.0 exact-old-SHA
  smoke, real OpenGrep 2.1.0 rule/SARIF smoke, production runtime smoke, and
  whitespace checks. npm reported the existing three audit findings.
- Installed Codex 0.172.0 exits the corrected real preflight successfully with
  `exact_zero_tool_model_input`; it makes no model request. The separate
  production live smoke returned a schema-valid two-domain security model, the
  reviewer reported no material findings, and the final 23-file / 482-test gate
  passed.
