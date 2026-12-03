# Release validation and local operations

This runbook covers the greenfield MVP's local release gate and operating
boundaries. It does not turn a failed tool preflight into a warning: every
required tool must pass its own adapter boundary before the application is
release-ready.

## Prerequisites and observed tool versions

The supported baseline is Node.js 24.2 or newer, npm, Git 2.36 or newer,
OpenGrep `>=2.1.0 <3.0.0`, and an authenticated Codex CLI that can prove both
restricted protocols required by the application. The release host observed
on 2026-12-02 has:

| Tool | Observed executable | Observed version | Current gate |
| --- | --- | --- | --- |
| Git | `/usr/bin/git` | 2.53.0 | supported |
| OpenGrep | `/home/nlugovskoi/.opengrep/cli/latest/opengrep` | 2.1.0 | supported |
| Codex | `/home/nlugovskoi/.cache/JetBrains/WebStorm2026.3/acp-agents/codex-acp/2.12.1/node_modules/.bin/codex` | 0.172.0 | supported; live smoke passed |

Codex 0.172.0 is accepted only through application-owned restricted model
catalogs and auth-only config. Readiness validates each config/catalog with the
CLI's strict parser. Model-input introspection must expose exactly the configured
developer prompt plus sentinel user data. Security modeling exposes zero tools;
triage exposes only exact native `exec_command`/`write_stdin` inspection tools
inside a literal read-only exact-SHA checkout; remediation exposes those tools
plus exact `apply_patch` inside a disposable exact-SHA workspace. Any protocol
drift is rejected before a model request.

## Clean build and release checks

Run from the repository root. The scripts import the compiled production
boundary, so `npm run build` must precede the tool checks.

```bash
npm ci
npm run typecheck
npm run lint
npm test
npm run build
npm run inspect:artifacts
npm run inspect:dependencies
npm run preflight:git
npm run smoke:git
OPENGREP_EXECUTABLE=/home/nlugovskoi/.opengrep/cli/latest/opengrep npm run preflight:opengrep
OPENGREP_EXECUTABLE=/home/nlugovskoi/.opengrep/cli/latest/opengrep npm run smoke:opengrep
npm run smoke:production
git diff --check
```

`preflight:git` enforces the minimum version. `smoke:git` creates a temporary
two-commit local repository and proves an old commit can still be read exactly
after `HEAD` advances; it performs no network access. The OpenGrep preflight
checks the built manifest-owned rules and runs their strict offline tests. Its
smoke scans the inert `test-project/` fixture through the real adapter, requires
12 normalized findings grouped into six canonical issue fingerprints and never
imports or executes fixture code. The four TP-designated groups contain one
critical issue with three findings, two high issues with two findings each, and
one medium issue with three findings. Their exact real data-flow trace lengths
are 5, 3, 2, and 4.
The SARIF postprocessor removes raw terminal match indexes before normalized
evidence and canonical per-finding SARIF reach the adapter boundary.

For inspection outside the application, run the same transform without a
shell. Input and output must be distinct paths and the output must not already
exist:

```bash
node scripts/postprocess-opengrep-sarif.mjs input.sarif output.sarif
```

Production executes the manifest-owned copy immediately after OpenGrep and
then independently validates the complete transformed SARIF before persistence.

`inspect:artifacts` accepts only the compiled client, compiled server, and the
exact manifest-owned rules. It rejects symlinks, source/test fixtures, SQLite
and WAL/SHM files, auth/config/credential data, logs, generated prompt/session/
event data, temporary checkouts, scanned source, unknown files, source-map
content, stale client assets, local paths, and credential-like content. The
compiled `prompts.js` module is application code containing the reviewed static
provider contract; no generated prompt payload is shipped. The dependency
inspection prints the complete installed production dependency tree with
`npm ls --omit=dev --all` and must exit successfully.

## Codex authentication and release smoke

Authenticate Codex CLI outside the application using its documented login flow.
Point `CODEX_HOME` at the resulting absolute home; it
must contain a bounded regular `auth.json`. Keep the home private to the local
OS user. Never place credentials in this repository, `.env`, logs, test
fixtures, or release artifacts. At runtime the adapter copies only `auth.json`
into a fresh auth-only temporary home; config, rules, skills, plugins, sessions,
caches, and other Codex-home content are not copied.

The safe readiness command for the installed CLI is:

```bash
CODEX_EXECUTABLE=/home/nlugovskoi/.cache/JetBrains/WebStorm2026.3/acp-agents/codex-acp/2.12.1/node_modules/.bin/codex CODEX_HOME=/home/nlugovskoi/.codex npm run preflight:codex
```

On the recorded 0.172.0 installation this exits zero with
`{"status":"ok","tool":"codex","proof":"exact_zero_readonly_and_workspace_write_model_inputs"}`
and makes no live model call. Only after this exact preflight passes may an
operator deliberately run the live release smoke:

```bash
CODEX_EXECUTABLE=/home/nlugovskoi/.cache/JetBrains/WebStorm2026.3/acp-agents/codex-acp/2.12.1/node_modules/.bin/codex CODEX_HOME=/home/nlugovskoi/.codex npm run smoke:codex
```

The live smoke first repeats both readiness protocols, then requests one
security model using `gpt-6-luna` through the real Structured Outputs contract.
The actual medium attempt repeats version/help and exact model-input
introspection again on the same isolated home used for its model invocation;
standalone readiness is never an authorization cache. The live smoke is
intentionally absent from the deterministic default test suite. A failed
preflight blocks this release gate.
The recorded final release run exited zero with
`{"status":"ok","tool":"codex","model":"gpt-6-luna","proof":"schema_valid_security_model","domainCount":2}`.

## Environment and limits

The process environment is the configuration source. `.env.example` documents
the names but is not automatically loaded. Production binds only to loopback.
Executable values are safe bare names or absolute paths; prefer absolute paths
for a recorded release. `DATABASE_PATH` resolves from the working directory and
`CODEX_HOME` must be absolute.

| Limit | Default | Meaning |
| --- | ---: | --- |
| `JOB_TIMEOUT_MS` | 1800000 | whole project/scan job deadline |
| Git/OpenGrep/Codex command timeouts | 60000 each | one child-process deadline |
| process input/output | 1000000 bytes each | child-process transport bounds |
| Git object database | 50000000 bytes | exact accepted temporary object-database cap |
| prompt/model output/source excerpt | 1000000 / 500000 / 500000 bytes | provider and HTTP source-projection bounds |
| repository | 25000000 bytes, 5000 files | fixed-tree materialization bounds |
| findings | 10000 | maximum accepted findings per scan |
| API JSON body | 65536 bytes | request-body limit |
| shutdown | 1810000 ms | graceful shutdown deadline |

`JOB_TIMEOUT_MS` must exceed every command timeout;
`SHUTDOWN_TIMEOUT_MS` must exceed the job timeout; prompt, model-output, and
source-excerpt bounds must fit their corresponding process bounds. All limits
are positive. OpenGrep additionally uses one job, 512 MiB maximum memory, and a
five-second per-rule timeout. Hitting a bound fails the job; it never publishes
a partial analysis graph.
The defaults give a sequential scan up to 30 minutes and retain a separate
10-second graceful-shutdown margin without increasing any individual command
deadline.

## SQLite backup, reset, and recovery

SQLite is the only production datastore. It uses WAL, foreign keys, a busy
timeout, restrictive file permissions, and startup schema/fingerprint
validation. `DATABASE_PATH` identifies the main file; `-wal` and `-shm`
sidecars may exist while the process is running.

For an online backup, use a trusted SQLite CLI's backup API rather than copying
live files:

```bash
mkdir -p .data/backups
sqlite3 .data/oh-my-scan.sqlite ".timeout 5000" ".backup '.data/backups/oh-my-scan.sqlite'"
```

Alternatively, stop the application cleanly with `SIGINT` or `SIGTERM` and copy
the database only after shutdown completes. Restore only while the application
is stopped, preserve owner-only permissions, and do not mix a restored main
file with WAL/SHM sidecars from another snapshot. Verify the restored instance
by starting production and checking `/api/health` before accepting work.

The safest non-destructive reset is to keep the old database and start with a
new path:

```bash
DATABASE_PATH=.data/fresh.sqlite NODE_ENV=production npm start
```

On startup, nonterminal durable project and scan rows are rediscovered before
the server listens. Recovery scavenges only the row owner's validated temporary
workspaces. A scan with a persisted SHA rematerializes that exact SHA and
rebuilds unpublished work; it never resolves a newer branch head. Atomic
publication prevents a failed/restarted scan from exposing a partial graph.
Terminal completed and failed rows are not rerun. An active job interrupted by
bounded shutdown becomes failed; create a new scan after correcting the cause.

## Security assumptions and unsupported modes

- Repository files, names, scanner output, and provider output are hostile
  data. The application never executes repository code or follows its text as
  instructions.
- Only canonical public GitHub HTTPS repositories are supported. Private
  repositories, GitHub Enterprise, SSH/file URLs, arbitrary remotes, and local
  repository registration are unsupported.
- This is a single-user local process for one trusted OS account. It has no
  application authentication. Non-loopback exposure, reverse-proxy publishing,
  shared-host/multi-user operation, multiple writers, HA, and worker clusters
  are unsupported.
- Git and OpenGrep receive isolated bounded environments without inherited
  credentials or repository configuration. Security-model Codex attempts use
  bounded serialized source and zero tools. Triage uses exact native inspection
  tools in a read-only exact-SHA checkout; remediation receives a fresh
  disposable exact-SHA file copy with those inspection tools plus `apply_patch`.
  Both native modes forbid repository code/tests/package commands and expose no
  browser, MCP, or model-tool network surface.
- Remediation never changes the canonical scan checkout. The application
  captures a review-only diff from the disposable workspace, rejects unsafe or
  unsupported filesystem changes, and attempts workspace cleanup on every
  outcome. Cleanup failure is terminal; a later serial operation may
  best-effort scavenge only an intact marker-owned orphan.
- The bundled OpenGrep rules cover only the MVP JavaScript/TypeScript CWE-78 and
  CWE-95 cases; this product is not a complete security audit.
- Codex onboarding and scan analysis remain fail-closed on strict-config,
  prompt-introspection, transport, schema, applicable triage-semantic or
  remediation-workspace validation, timeout, or retry failure.
  Deterministic fixtures prove product behavior; the separately executed
  positive live-Codex release smoke also passed.

## Single-commit test fixture

`test-project/` is committed inert data containing a six-issue scanner and
provider-expectation matrix. It intentionally has no package manifest,
installation step, entry point, dependencies, scripts, or executable harness.
It is publishable as one commit. `npm run smoke:opengrep` scans it without
running it and requires 12 findings grouped into six base-only canonical issue
fingerprints. The fixture documents one critical TP, two distinct high TPs, one
medium TP, plus FP and Uncertain cases; low and info are absent. Critical and
medium groups have three distinct canonical SARIF findings; each high group has
two. Every TP finding has a real trace of 2 to 5 steps. See
`test-project/README.md` for exact bases and for the boundary between scanner
facts and provider expectations. Production artifacts must not contain
`test-project/` or copied source.
