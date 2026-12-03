import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { chmod, lstat, mkdir, mkdtemp, opendir, readFile, readdir, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { normalizeScannerEvidence } from "../../normalization.js";
import type { ProcessRequest, ProcessResult, ProcessRunnerPort } from "../../ports.js";
import { ProcessRunError } from "../../process/errors.js";
import { NodeProcessRunner } from "../../process/process-runner.js";
import { RepositorySourceError } from "./errors.js";
import { GitSourceAdapter, type GitSourceAdapterOptions } from "./git-source-adapter.js";

const CANONICAL_URL = "https://github.com/example/security-project";
const WORKSPACE = { kind: "project", projectId: 1 } as const;
const temporaryDirectories: string[] = [];

function runGit(cwd: string, args: readonly string[]): string {
  return execFileSync("git", args, {
    cwd,
    encoding: "utf8",
    env: {
      GIT_CONFIG_NOSYSTEM: "1",
      GIT_TERMINAL_PROMPT: "0",
      HOME: cwd,
      LANG: "C",
      LC_ALL: "C",
      PATH: process.env.PATH,
    },
    stdio: ["ignore", "pipe", "pipe"],
  }).trim();
}

function delay(milliseconds: number): Promise<void> {
  return new Promise((resolveDelay) => {
    setTimeout(resolveDelay, milliseconds);
  });
}

interface RepositoryFixture {
  root: string;
  remote: string;
  work: string;
  firstCommit: string;
  secondCommit: string;
}

async function createRepositoryFixture(): Promise<RepositoryFixture> {
  const root = await mkdtemp(join(tmpdir(), "oh-my-scan-git-test-"));
  temporaryDirectories.push(root);
  const remote = join(root, "remote.git");
  const work = join(root, "work");
  await mkdir(work);
  runGit(root, ["init", "--bare", remote]);
  runGit(remote, ["config", "uploadpack.allowFilter", "true"]);
  runGit(work, ["init", "--initial-branch=main"]);
  runGit(work, ["config", "user.email", "tests@example.invalid"]);
  runGit(work, ["config", "user.name", "Tests"]);
  await mkdir(join(work, "src"));
  await writeFile(join(work, "src", "app.ts"), "first\nconst vulnerable = true;\nthird\n", "utf8");
  await writeFile(join(work, "README.md"), "# Safe fixture\n", "utf8");
  await writeFile(join(work, "binary.bin"), Buffer.from([0, 1, 2, 3]));
  await writeFile(join(work, "invalid.txt"), Buffer.from([0xc3, 0x28]));
  await writeFile(join(work, ".gitattributes"), "*.txt filter=hostile\n", "utf8");
  runGit(work, ["add", "."]);
  runGit(work, ["commit", "-m", "first"]);
  const firstCommit = runGit(work, ["rev-parse", "HEAD"]);
  runGit(work, ["remote", "add", "origin", remote]);
  runGit(work, ["push", "-u", "origin", "main"]);
  runGit(remote, ["symbolic-ref", "HEAD", "refs/heads/main"]);
  await writeFile(join(work, "src", "app.ts"), "new-head\nconst vulnerable = false;\n", "utf8");
  await writeFile(join(work, "later.ts"), "only second commit\n", "utf8");
  runGit(work, ["add", "."]);
  runGit(work, ["commit", "-m", "second"]);
  const secondCommit = runGit(work, ["rev-parse", "HEAD"]);
  runGit(work, ["push", "origin", "main"]);
  return { root, remote, work, firstCommit, secondCommit };
}

class LocalRemoteProcessRunner implements ProcessRunnerPort {
  readonly calls: ProcessRequest[] = [];
  private readonly delegate = new NodeProcessRunner();

  constructor(
    private readonly remote: string,
    private readonly afterRun?: (request: ProcessRequest, result: ProcessResult) => void | Promise<void>,
  ) {}

  async run(request: ProcessRequest): Promise<ProcessResult> {
    this.calls.push(request);
    const args = request.args.map((argument) => {
      if (argument === CANONICAL_URL) {
        return this.remote;
      }
      if (argument === "protocol.file.allow=never") {
        return "protocol.file.allow=always";
      }
      return argument;
    });
    const mapped = { ...request, args };
    const result = await this.delegate.run(mapped);
    await this.afterRun?.(mapped, result);
    return result;
  }
}

class PeakTrackingLocalRemoteProcessRunner implements ProcessRunnerPort {
  readonly calls: ProcessRequest[] = [];
  peakObjectDatabaseBytes = 0;
  abortedFetches = 0;
  private readonly delegate = new NodeProcessRunner();

  constructor(private readonly remote: string) {}

  async run(request: ProcessRequest): Promise<ProcessResult> {
    this.calls.push(request);
    const args = request.args.map((argument) => {
      if (argument === CANONICAL_URL) {
        return this.remote;
      }
      if (argument === "protocol.file.allow=never") {
        return "protocol.file.allow=always";
      }
      return argument;
    });
    const mapped = { ...request, args };
    const gitDirectoryIndex = args.indexOf("--git-dir");
    const gitDirectory = gitDirectoryIndex < 0 ? undefined : args[gitDirectoryIndex + 1];
    if (!args.includes("fetch") || gitDirectory === undefined) {
      return this.delegate.run(mapped);
    }

    let polling = true;
    const sample = async (): Promise<void> => {
      while (polling) {
        try {
          this.peakObjectDatabaseBytes = Math.max(
            this.peakObjectDatabaseBytes,
            await directoryBytes(join(gitDirectory, "objects")),
          );
        } catch {
          // Pack tempfiles may be renamed between directory enumeration and stat.
        }
        await delay(1);
      }
    };
    const sampling = sample();
    try {
      return await this.delegate.run(mapped);
    } catch (error) {
      if (error instanceof ProcessRunError && error.code === "aborted") {
        this.abortedFetches += 1;
      }
      throw error;
    } finally {
      polling = false;
      await sampling;
      try {
        this.peakObjectDatabaseBytes = Math.max(
          this.peakObjectDatabaseBytes,
          await directoryBytes(join(gitDirectory, "objects")),
        );
      } catch {
        // The adapter owns final cleanup after the runner settles.
      }
    }
  }
}

function objectExistsWithoutLazyFetch(gitDirectory: string, objectId: string): boolean {
  try {
    execFileSync("git", ["--git-dir", gitDirectory, "cat-file", "-e", objectId], {
      env: {
        GIT_CONFIG_NOSYSTEM: "1",
        GIT_NO_LAZY_FETCH: "1",
        HOME: dirname(gitDirectory),
        LANG: "C",
        LC_ALL: "C",
        PATH: process.env.PATH,
      },
      stdio: "ignore",
    });
    return true;
  } catch {
    return false;
  }
}

async function directoryBytes(path: string): Promise<number> {
  let total = 0;
  const pending = [path];
  while (pending.length > 0) {
    const directory = pending.pop();
    if (directory === undefined) {
      break;
    }
    const stream = await opendir(directory);
    for await (const entry of stream) {
      const absolute = join(directory, entry.name);
      const info = await lstat(absolute);
      if (info.isDirectory()) {
        pending.push(absolute);
      } else if (info.isFile()) {
        total += info.size;
      }
    }
  }
  return total;
}

class QueueProcessRunner implements ProcessRunnerPort {
  readonly calls: ProcessRequest[] = [];

  constructor(private readonly outcomes: Array<ProcessResult | Error>) {}

  run(request: ProcessRequest): Promise<ProcessResult> {
    this.calls.push(request);
    const outcome = this.outcomes.shift();
    if (outcome === undefined) {
      return Promise.reject(new Error("unexpected call"));
    }
    return outcome instanceof Error ? Promise.reject(outcome) : Promise.resolve(outcome);
  }
}

class CallbackProcessRunner implements ProcessRunnerPort {
  constructor(private readonly callback: (request: ProcessRequest) => ProcessResult | Promise<ProcessResult>) {}

  run(request: ProcessRequest): Promise<ProcessResult> {
    return Promise.resolve(this.callback(request));
  }
}

function options(
  processRunner: ProcessRunnerPort,
  temporaryRoot?: string,
  overrides: Partial<GitSourceAdapterOptions> = {},
): GitSourceAdapterOptions {
  return {
    processRunner,
    gitExecutable: "git",
    commandTimeoutMs: 5_000,
    maxProcessInputBytes: 2_000_000,
    maxProcessOutputBytes: 2_000_000,
    maxObjectDatabaseBytes: 4_000_000,
    maxRepositoryBytes: 2_000_000,
    maxRepositoryFiles: 100,
    maxSourceContextBytes: 100_000,
    temporaryRoot,
    ...overrides,
  };
}

function finding(file = "src/app.ts", line = 2) {
  return normalizeScannerEvidence({
    fingerprint: "stable-fingerprint",
    sarif: { version: "2.1.0" },
    issueMetadata: {
      ruleId: "test.rule",
      cwe: "CWE-79",
      title: "Test issue",
      description: "Test description",
    },
    primaryLocation: { file, line, column: 1 },
    trace: [
      { kind: "source", location: { file, line: 1 }, explanation: "source" },
      { kind: "sink", location: { file, line, column: 1 }, explanation: "same exact primary" },
    ],
  });
}

function expectSafeError(error: unknown, code: RepositorySourceError["code"]): void {
  expect(error).toBeInstanceOf(RepositorySourceError);
  expect(error).toMatchObject({ code });
  expect(Object.keys(error as object).sort()).toEqual(["code", "name"]);
}

afterEach(async () => {
  await Promise.all(temporaryDirectories.splice(0).map((path) => rm(path, { force: true, recursive: true })));
});

describe("GitSourceAdapter URL and process boundary", () => {
  it.each([
    "http://github.com/owner/repo",
    "https://user@github.com/owner/repo",
    "https://github.com:443/owner/repo",
    "https://github.com/owner/repo?ref=main",
    "https://github.com/owner/repo#main",
    "https://github.com/owner/repo?",
    "https://github.com/owner/repo#",
    "https://github.com/owner/repo/extra",
    "https://github.com/owner%2frepo/name",
    "https://github.com/owner/repo%2fextra",
    "https://github.com/owner/repo\\extra",
    "https://github.com/owner\\repo/name",
    "https://github.com/owner/x/../repo",
    "https://github.com/owner/./repo",
    "https://github.com/owner/..",
    " https://github.com/owner/repo",
    "git@github.com:owner/repo.git",
    "httpſ://github.com/owner/repo",
  ])("rejects unsafe repository input before process execution: %s", async (url) => {
    const runner = new QueueProcessRunner([]);
    const adapter = new GitSourceAdapter(options(runner));
    let caught: unknown;
    try {
      await adapter.resolveDefaultCommit(url, WORKSPACE);
    } catch (error) {
      caught = error;
    }
    expectSafeError(caught, "invalid_repository");
    expect(runner.calls).toHaveLength(0);
  });

  it("canonicalizes accepted GitHub input and uses a locked-down explicit process request", async () => {
    const sha = "a".repeat(40);
    const runner = new QueueProcessRunner([{ exitCode: 0, stderr: "", stdout: `ref: refs/heads/main\tHEAD\n${sha}\tHEAD\n` }]);
    const adapter = new GitSourceAdapter(options(runner));

    await expect(adapter.resolveDefaultCommit("HTTPS://GITHUB.COM/Example/Security-Project.git/", WORKSPACE)).resolves.toBe(sha);
    const call = runner.calls[0];
    expect(call).toBeDefined();
    expect(call?.args).toContain(CANONICAL_URL);
    expect(call?.args).toContain("core.hooksPath=/dev/null");
    expect(call?.args).toContain("credential.helper=");
    expect(call?.args).toContain("protocol.ext.allow=never");
    expect(call?.args).toContain("http.followRedirects=false");
    expect(call?.environment).toMatchObject({
      GCM_INTERACTIVE: "Never",
      GIT_CONFIG_NOSYSTEM: "1",
      GIT_LFS_SKIP_SMUDGE: "1",
      GIT_TERMINAL_PROMPT: "0",
      LANG: "C",
      LC_ALL: "C",
    });
    expect(call?.environment).not.toHaveProperty("PATH");
    expect(call?.environment).not.toHaveProperty("SSH_AUTH_SOCK");
  });

  it.each([
    "",
    `${"A".repeat(40)}\tHEAD\n`,
    `${"a".repeat(40)}\trefs/heads/main\n`,
    `${"a".repeat(40)}\tHEAD\n${"b".repeat(40)}\tHEAD\n`,
    `raw-secret ${"a".repeat(40)}\tHEAD\n`,
  ])("rejects malformed or ambiguous default-HEAD output", async (stdout) => {
    const runner = new QueueProcessRunner([{ exitCode: 0, stderr: "secret stderr", stdout }]);
    const adapter = new GitSourceAdapter(options(runner));
    await expect(adapter.resolveDefaultCommit(CANONICAL_URL, WORKSPACE)).rejects.toMatchObject({ code: "invalid_commit" });
  });

  it("maps process failures and nonzero exits to context-free errors", async () => {
    const runner = new QueueProcessRunner([new ProcessRunError("timed_out"), {
      exitCode: 128,
      stdout: "secret stdout",
      stderr: "secret path /private/repo",
    }]);
    const adapter = new GitSourceAdapter(options(runner));
    for (let attempt = 0; attempt < 2; attempt += 1) {
      let caught: unknown;
      try {
        await adapter.resolveDefaultCommit(CANONICAL_URL, WORKSPACE);
      } catch (error) {
        caught = error;
      }
      expectSafeError(caught, "unavailable");
      expect(`${(caught as Error).message}\n${(caught as Error).stack}`).not.toContain("secret");
    }
  });

  it("maps a process abort without exposing AbortSignal reason", async () => {
    const runner = new QueueProcessRunner([new ProcessRunError("aborted")]);
    const adapter = new GitSourceAdapter(options(runner));
    await expect(adapter.resolveDefaultCommit(CANONICAL_URL, WORKSPACE)).rejects.toMatchObject({ code: "aborted" });
  });

  it("rejects a pre-aborted or non-branded signal without starting Git", async () => {
    const runner = new QueueProcessRunner([]);
    const adapter = new GitSourceAdapter(options(runner));
    const controller = new AbortController();
    controller.abort("private reason");
    await expect(adapter.resolveDefaultCommit(CANONICAL_URL, WORKSPACE, controller.signal)).rejects.toMatchObject({ code: "aborted" });
    await expect(adapter.resolveDefaultCommit(CANONICAL_URL, WORKSPACE, { aborted: false } as AbortSignal)).rejects.toMatchObject({
      code: "invalid_source",
    });
    expect(runner.calls).toHaveLength(0);
  });

  it("validates commit syntax before creating a process", async () => {
    const runner = new QueueProcessRunner([]);
    const adapter = new GitSourceAdapter(options(runner));
    await expect(adapter.materializeCommit(CANONICAL_URL, "HEAD", WORKSPACE)).rejects.toMatchObject({ code: "invalid_commit" });
    await expect(adapter.materializeCommit(CANONICAL_URL, "A".repeat(40), WORKSPACE)).rejects.toMatchObject({ code: "invalid_commit" });
    expect(runner.calls).toHaveLength(0);
  });

  it("accepts only canonical disjoint processing/source scan workspace owners", async () => {
    const runner = new QueueProcessRunner([]);
    const adapter = new GitSourceAdapter(options(runner));
    const invalidOwners = [
      { kind: "scan", scanId: 1 },
      { kind: "scan_processing", scanId: 0 },
      { kind: "scan_source", scanId: 1, projectId: 1 },
    ];
    for (const owner of invalidOwners) {
      await expect(adapter.cleanupWorkspace(owner as never)).rejects.toMatchObject({ code: "invalid_source" });
    }
    expect(runner.calls).toHaveLength(0);
  });

  it("never deletes a planted predicted generation when creation loses an EEXIST race", async () => {
    const root = await mkdtemp(join(tmpdir(), "oh-my-scan-generation-race-test-"));
    temporaryDirectories.push(root);
    const runner = new QueueProcessRunner([]);
    const adapter = new GitSourceAdapter(options(runner, root));
    const { generationNamespace } = adapter as unknown as { generationNamespace: string };
    const predicted = join(root, `oh-my-scan-git-project-1-checkout-${generationNamespace}-1`);
    const sibling = join(root, `oh-my-scan-git-project-1-checkout-${generationNamespace}-9`);
    const otherOwner = join(root, `oh-my-scan-git-scan-processing-8-checkout-${generationNamespace}-1`);
    await Promise.all([mkdir(predicted), mkdir(sibling), mkdir(otherOwner)]);
    await Promise.all([
      writeFile(join(predicted, "planted-secret"), "predicted survives", "utf8"),
      writeFile(join(sibling, "sibling-secret"), "sibling survives", "utf8"),
      writeFile(join(otherOwner, "other-owner-secret"), "other owner survives", "utf8"),
    ]);

    const failure = await adapter.materializeCommit(
      CANONICAL_URL,
      "a".repeat(40),
      WORKSPACE,
    ).catch((error: unknown) => error);

    expectSafeError(failure, "unavailable");
    await expect(readFile(join(predicted, "planted-secret"), "utf8")).resolves.toBe("predicted survives");
    await expect(readFile(join(sibling, "sibling-secret"), "utf8")).resolves.toBe("sibling survives");
    await expect(readFile(join(otherOwner, "other-owner-secret"), "utf8")).resolves.toBe("other owner survives");
    expect(runner.calls).toHaveLength(0);
  });

  it("surfaces a sanitized cleanup failure", async () => {
    const root = await mkdtemp(join(tmpdir(), "oh-my-scan-cleanup-test-"));
    temporaryDirectories.push(root);
    const sha = "a".repeat(40);
    const runner = new CallbackProcessRunner(async () => {
      await chmod(root, 0o500);
      return { exitCode: 0, stderr: "", stdout: `${sha}\tHEAD\n` };
    });
    const adapter = new GitSourceAdapter(options(runner, root));
    try {
      await expect(adapter.resolveDefaultCommit(CANONICAL_URL, WORKSPACE)).rejects.toMatchObject({ code: "cleanup_failed" });
    } finally {
      await chmod(root, 0o700);
    }
  });
});

describe("GitSourceAdapter real Git boundary", () => {
  it("resolves HEAD but materializes the requested older SHA exactly", async () => {
    const fixture = await createRepositoryFixture();
    const runner = new LocalRemoteProcessRunner(fixture.remote);
    const adapter = new GitSourceAdapter(options(runner, fixture.root));

    await expect(adapter.resolveDefaultCommit(CANONICAL_URL, WORKSPACE)).resolves.toBe(fixture.secondCommit);
    const checkout = await adapter.materializeCommit(CANONICAL_URL, fixture.firstCommit, WORKSPACE);
    expect(checkout.commitSha).toBe(fixture.firstCommit);
    const fetchCall = runner.calls.find(({ args }) => args.includes("fetch"));
    expect(fetchCall?.args).toContain(fixture.firstCommit);
    expect(fetchCall?.args).not.toContain(fixture.secondCommit);
    const treeCallIndex = runner.calls.findIndex(({ args }) => args.includes("ls-tree"));
    const checkoutCallIndex = runner.calls.findIndex(({ args }) => args.includes("checkout-index"));
    expect(treeCallIndex).toBeGreaterThanOrEqual(0);
    expect(checkoutCallIndex).toBeGreaterThan(treeCallIndex);
    await expect(readFile(join(checkout.rootPath, "src", "app.ts"), "utf8")).resolves.toContain("vulnerable = true");
    await expect(lstat(join(checkout.rootPath, "later.ts"))).rejects.toMatchObject({ code: "ENOENT" });

    const source = JSON.parse(await adapter.buildRepositorySource(checkout)) as {
      files: Array<{ path: string; content: string; truncated: boolean }>;
    };
    expect(source.files.map(({ path }) => path)).toEqual([".gitattributes", "README.md", "src/app.ts"]);
    expect(source.files.find(({ path }) => path === "src/app.ts")?.content).toContain("vulnerable = true");
    expect(source.files).not.toContainEqual(expect.objectContaining({ path: "binary.bin" }));
    expect(source.files).not.toContainEqual(expect.objectContaining({ path: "invalid.txt" }));

    await checkout.cleanup();
    await checkout.cleanup();
    await expect(lstat(checkout.rootPath)).rejects.toMatchObject({ code: "ENOENT" });
  });

  it("isolates overlapping same-scan generations, stale handles, and owner scavenging", async () => {
    const fixture = await createRepositoryFixture();
    const adapter = new GitSourceAdapter(options(
      new LocalRemoteProcessRunner(fixture.remote),
      fixture.root,
    ));
    const scanOwner = { kind: "scan_source", scanId: 73 } as const;
    const otherOwner = { kind: "project", projectId: 41 } as const;
    const [first, second, other] = await Promise.all([
      adapter.materializeCommit(CANONICAL_URL, fixture.firstCommit, scanOwner),
      adapter.materializeCommit(CANONICAL_URL, fixture.firstCommit, scanOwner),
      adapter.materializeCommit(CANONICAL_URL, fixture.firstCommit, otherOwner),
    ]);

    expect(first.rootPath).not.toBe(second.rootPath);
    expect((await lstat(first.rootPath)).ino).not.toBe((await lstat(second.rootPath)).ino);
    await first.cleanup();
    await expect(adapter.buildRepositorySource(second)).resolves.toContain("src/app.ts");

    await adapter.cleanupWorkspace(scanOwner);
    await expect(lstat(second.rootPath)).rejects.toMatchObject({ code: "ENOENT" });
    await expect(adapter.buildRepositorySource(other)).resolves.toContain("src/app.ts");

    const newer = await adapter.materializeCommit(CANONICAL_URL, fixture.firstCommit, scanOwner);
    await second.cleanup();
    await expect(adapter.buildRepositorySource(newer)).resolves.toContain("src/app.ts");
    await newer.cleanup();
    await other.cleanup();
    expect((await readdir(fixture.root)).filter((name) => name.startsWith("oh-my-scan-git-"))).toEqual([]);
  });

  it("keeps active completed-scan source generations isolated from processing scavenging", async () => {
    const fixture = await createRepositoryFixture();
    const adapter = new GitSourceAdapter(options(
      new LocalRemoteProcessRunner(fixture.remote),
      fixture.root,
    ));
    const sourceOwner = { kind: "scan_source", scanId: 91 } as const;
    const processingOwner = { kind: "scan_processing", scanId: 91 } as const;
    const sourceCheckout = await adapter.materializeCommit(
      CANONICAL_URL,
      fixture.firstCommit,
      sourceOwner,
    );
    const processingCheckout = await adapter.materializeCommit(
      CANONICAL_URL,
      fixture.firstCommit,
      processingOwner,
    );

    await adapter.cleanupWorkspace(processingOwner);

    await expect(lstat(processingCheckout.rootPath)).rejects.toMatchObject({ code: "ENOENT" });
    await expect(adapter.buildRepositorySource(sourceCheckout)).resolves.toContain("src/app.ts");
    await sourceCheckout.cleanup();
  });

  it("returns deterministic primary/trace excerpts with exact-location deduplication", async () => {
    const fixture = await createRepositoryFixture();
    const adapter = new GitSourceAdapter(options(new LocalRemoteProcessRunner(fixture.remote), fixture.root));
    const checkout = await adapter.materializeCommit(CANONICAL_URL, fixture.firstCommit, WORKSPACE);

    const context = await adapter.buildFindingSourceContext(checkout, finding());
    expect(context.excerpts).toHaveLength(2);
    expect(context.excerpts[0]).toMatchObject({
      location: { file: "src/app.ts", line: 2, column: 1 },
      startLine: 1,
      lines: ["first", "const vulnerable = true;", "third"],
    });
    expect(context.excerpts[1]?.location).toMatchObject({ file: "src/app.ts", line: 1 });
    await expect(adapter.loadFindingSourceExcerpts(checkout, finding())).resolves.toEqual(context.excerpts);
    await checkout.cleanup();
  });

  it.each([
    ["missing file", "missing.ts", 1, "invalid_source"],
    ["binary file", "binary.bin", 1, "invalid_source"],
    ["invalid UTF-8", "invalid.txt", 1, "invalid_source"],
    ["line outside file", "src/app.ts", 99, "invalid_source"],
  ] as const)("rejects %s with a sanitized source failure", async (_name, file, line, code) => {
    const fixture = await createRepositoryFixture();
    const adapter = new GitSourceAdapter(options(new LocalRemoteProcessRunner(fixture.remote), fixture.root));
    const checkout = await adapter.materializeCommit(CANONICAL_URL, fixture.firstCommit, WORKSPACE);
    await expect(adapter.loadFindingSourceExcerpts(checkout, finding(file, line))).rejects.toMatchObject({ code });
    await checkout.cleanup();
  });

  it("validates location columns and end lines against exact source", async () => {
    const fixture = await createRepositoryFixture();
    const adapter = new GitSourceAdapter(options(new LocalRemoteProcessRunner(fixture.remote), fixture.root));
    const checkout = await adapter.materializeCommit(CANONICAL_URL, fixture.firstCommit, WORKSPACE);
    const badColumn = { ...finding(), primaryLocation: { file: "src/app.ts", line: 1, column: 99 } };
    const badEnd = { ...finding(), primaryLocation: { file: "src/app.ts", line: 1, endLine: 99, endColumn: 1 } };
    await expect(adapter.loadFindingSourceExcerpts(checkout, badColumn)).rejects.toMatchObject({ code: "invalid_source" });
    await expect(adapter.loadFindingSourceExcerpts(checkout, badEnd)).rejects.toMatchObject({ code: "invalid_source" });
    await checkout.cleanup();
  });

  it("detects post-materialization replacement rather than following a symlink", async () => {
    const fixture = await createRepositoryFixture();
    const adapter = new GitSourceAdapter(options(new LocalRemoteProcessRunner(fixture.remote), fixture.root));
    const checkout = await adapter.materializeCommit(CANONICAL_URL, fixture.firstCommit, WORKSPACE);
    const sourceDirectory = join(checkout.rootPath, "src");
    const sourceFile = join(sourceDirectory, "app.ts");
    await chmod(sourceDirectory, 0o755);
    await rm(sourceFile);
    await symlink(join(fixture.work, "src", "app.ts"), sourceFile);

    await expect(adapter.loadFindingSourceExcerpts(checkout, finding())).rejects.toMatchObject({ code: "invalid_source" });
    await checkout.cleanup();
  });

  it("rejects a committed symlink before materialization and removes the temporary checkout", async () => {
    const fixture = await createRepositoryFixture();
    const linkPath = join(fixture.work, "repo-link");
    await symlink("src/app.ts", linkPath);
    runGit(fixture.work, ["add", "repo-link"]);
    runGit(fixture.work, ["commit", "-m", "symlink"]);
    const symlinkCommit = runGit(fixture.work, ["rev-parse", "HEAD"]);
    runGit(fixture.work, ["push", "origin", "main"]);
    const adapter = new GitSourceAdapter(options(new LocalRemoteProcessRunner(fixture.remote), fixture.root));

    await expect(adapter.materializeCommit(CANONICAL_URL, symlinkCommit, WORKSPACE)).rejects.toMatchObject({ code: "invalid_tree" });
    const children = await (await import("node:fs/promises")).readdir(fixture.root);
    expect(children.filter((name) => name.startsWith("oh-my-scan-git-"))).toEqual([]);
  });

  it("rejects gitlinks, control-character paths, and case-conflicting paths before materialization", async () => {
    const gitlinkFixture = await createRepositoryFixture();
    runGit(gitlinkFixture.work, [
      "update-index", "--add", "--cacheinfo", `160000,${gitlinkFixture.firstCommit},nested-project`,
    ]);
    runGit(gitlinkFixture.work, ["commit", "-m", "gitlink"]);
    const gitlinkCommit = runGit(gitlinkFixture.work, ["rev-parse", "HEAD"]);
    runGit(gitlinkFixture.work, ["push", "origin", "main"]);
    const gitlinkAdapter = new GitSourceAdapter(options(
      new LocalRemoteProcessRunner(gitlinkFixture.remote),
      gitlinkFixture.root,
    ));
    await expect(gitlinkAdapter.materializeCommit(CANONICAL_URL, gitlinkCommit, WORKSPACE)).rejects.toMatchObject({
      code: "invalid_tree",
    });

    const pathFixture = await createRepositoryFixture();
    await writeFile(join(pathFixture.work, "bad\nname.ts"), "bad path\n", "utf8");
    runGit(pathFixture.work, ["add", "."]);
    runGit(pathFixture.work, ["commit", "-m", "hostile path"]);
    const hostilePathCommit = runGit(pathFixture.work, ["rev-parse", "HEAD"]);
    runGit(pathFixture.work, ["push", "origin", "main"]);
    const pathAdapter = new GitSourceAdapter(options(new LocalRemoteProcessRunner(pathFixture.remote), pathFixture.root));
    await expect(pathAdapter.materializeCommit(CANONICAL_URL, hostilePathCommit, WORKSPACE)).rejects.toMatchObject({
      code: "invalid_tree",
    });

    const caseFixture = await createRepositoryFixture();
    await writeFile(join(caseFixture.work, "Case.ts"), "one\n", "utf8");
    await writeFile(join(caseFixture.work, "case.ts"), "two\n", "utf8");
    runGit(caseFixture.work, ["add", "."]);
    runGit(caseFixture.work, ["commit", "-m", "case conflict"]);
    const caseCommit = runGit(caseFixture.work, ["rev-parse", "HEAD"]);
    runGit(caseFixture.work, ["push", "origin", "main"]);
    const caseAdapter = new GitSourceAdapter(options(new LocalRemoteProcessRunner(caseFixture.remote), caseFixture.root));
    await expect(caseAdapter.materializeCommit(CANONICAL_URL, caseCommit, WORKSPACE)).rejects.toMatchObject({ code: "invalid_tree" });
  });

  it("enforces declared file and byte limits before checkout", async () => {
    const fixture = await createRepositoryFixture();
    const runner = new LocalRemoteProcessRunner(fixture.remote);
    const fileLimited = new GitSourceAdapter(options(runner, fixture.root, { maxRepositoryFiles: 1 }));
    await expect(fileLimited.materializeCommit(CANONICAL_URL, fixture.firstCommit, WORKSPACE)).rejects.toMatchObject({ code: "repository_limit" });
    expect(runner.calls.some(({ args }) => args.includes("checkout-index"))).toBe(false);
    const byteLimited = new GitSourceAdapter(options(runner, fixture.root, { maxRepositoryBytes: 4 }));
    await expect(byteLimited.materializeCommit(CANONICAL_URL, fixture.firstCommit, WORKSPACE)).rejects.toMatchObject({ code: "repository_limit" });
  });

  it.each([
    ["incompressible", () => randomBytes(2_000_000)],
    ["highly compressible", () => Buffer.alloc(2_000_000, 97)],
  ] as const)("keeps an oversized %s blob absent through final repository-limit rejection", async (_kind, content) => {
    const fixture = await createRepositoryFixture();
    const largePath = join(fixture.work, "large.bin");
    await writeFile(largePath, content());
    runGit(fixture.work, ["add", "large.bin"]);
    runGit(fixture.work, ["commit", "-m", "large incompressible blob"]);
    const commit = runGit(fixture.work, ["rev-parse", "HEAD"]);
    const blob = runGit(fixture.work, ["rev-parse", "HEAD:large.bin"]);
    runGit(fixture.work, ["push", "origin", "main"]);
    const blobPresenceAfterFetch: boolean[] = [];
    const objectDatabaseBytes: number[] = [];
    const fetchResults: ProcessResult[] = [];
    const runner = new LocalRemoteProcessRunner(fixture.remote, async (request, result) => {
      if (request.args.includes("fetch") && request.args.some((argument) => argument.startsWith("--filter=blob:"))) {
        fetchResults.push(result);
        const gitDirectoryIndex = request.args.indexOf("--git-dir");
        const gitDirectory = request.args[gitDirectoryIndex + 1];
        expect(gitDirectory).toBeDefined();
        objectDatabaseBytes.push(await directoryBytes(join(gitDirectory ?? "", "objects")));
        blobPresenceAfterFetch.push(objectExistsWithoutLazyFetch(gitDirectory ?? "", blob));
      }
    });
    const adapter = new GitSourceAdapter(options(runner, fixture.root, { maxRepositoryBytes: 1_024 }));

    let caught: unknown;
    try {
      await adapter.materializeCommit(CANONICAL_URL, commit, WORKSPACE);
    } catch (error) {
      caught = error;
    }
    expect(caught).toMatchObject({ code: "repository_limit" });
    expect(fetchResults.every(({ exitCode, stderr, stdout }) => exitCode === 0 && stderr === "" && stdout === "")).toBe(true);
    expect(blobPresenceAfterFetch.length).toBeGreaterThanOrEqual(2);
    expect(blobPresenceAfterFetch.every((present) => !present)).toBe(true);
    expect(objectDatabaseBytes.at(-1)).toBeLessThan(200_000);
    expect(runner.calls.some(({ args }) => args.includes("cat-file"))).toBe(true);
    expect(runner.calls.some(({ args }) => args.includes("checkout-index"))).toBe(false);
  });

  it("hydrates varied blob sizes in bounded filter rounds without exceeding the accepted total", async () => {
    const fixture = await createRepositoryFixture();
    await writeFile(join(fixture.work, "size-100.bin"), randomBytes(100));
    await writeFile(join(fixture.work, "size-400.bin"), randomBytes(400));
    await writeFile(join(fixture.work, "size-900.bin"), randomBytes(900));
    runGit(fixture.work, ["add", "."]);
    runGit(fixture.work, ["commit", "-m", "varied sizes"]);
    const commit = runGit(fixture.work, ["rev-parse", "HEAD"]);
    runGit(fixture.work, ["push", "origin", "main"]);
    const runner = new LocalRemoteProcessRunner(fixture.remote);
    const adapter = new GitSourceAdapter(options(runner, fixture.root, { maxRepositoryBytes: 2_000 }));

    const checkout = await adapter.materializeCommit(CANONICAL_URL, commit, WORKSPACE);
    const hydrationFilters = runner.calls.flatMap(({ args }) =>
      args.filter((argument) => argument.startsWith("--filter=blob:limit=")));
    expect(hydrationFilters.length).toBeGreaterThan(1);
    await expect(readFile(join(checkout.rootPath, "size-900.bin"))).resolves.toHaveLength(900);
    await checkout.cleanup();
  });

  it("counts duplicate blob object IDs once per repository path without hydrating an over-budget object", async () => {
    const fixture = await createRepositoryFixture();
    const duplicate = randomBytes(600);
    await writeFile(join(fixture.work, "duplicate-a.bin"), duplicate);
    await writeFile(join(fixture.work, "duplicate-b.bin"), duplicate);
    runGit(fixture.work, ["add", "."]);
    runGit(fixture.work, ["commit", "-m", "duplicate blob paths"]);
    const commit = runGit(fixture.work, ["rev-parse", "HEAD"]);
    const blob = runGit(fixture.work, ["rev-parse", "HEAD:duplicate-a.bin"]);
    expect(runGit(fixture.work, ["rev-parse", "HEAD:duplicate-b.bin"])).toBe(blob);
    runGit(fixture.work, ["push", "origin", "main"]);
    const blobPresence: boolean[] = [];
    const runner = new LocalRemoteProcessRunner(fixture.remote, (request) => {
      if (request.args.includes("fetch") && request.args.some((argument) => argument.startsWith("--filter=blob:"))) {
        const index = request.args.indexOf("--git-dir");
        blobPresence.push(objectExistsWithoutLazyFetch(request.args[index + 1] ?? "", blob));
      }
    });
    const adapter = new GitSourceAdapter(options(runner, fixture.root, { maxRepositoryBytes: 1_100 }));

    await expect(adapter.materializeCommit(CANONICAL_URL, commit, WORKSPACE)).rejects.toMatchObject({ code: "repository_limit" });
    expect(blobPresence.every((present) => !present)).toBe(true);
  });

  it("fails closed when the remote ignores the required blob filter", async () => {
    const fixture = await createRepositoryFixture();
    runGit(fixture.remote, ["config", "uploadpack.allowFilter", "false"]);
    const adapter = new GitSourceAdapter(options(new LocalRemoteProcessRunner(fixture.remote), fixture.root));
    let caught: unknown;
    try {
      await adapter.materializeCommit(CANONICAL_URL, fixture.firstCommit, WORKSPACE);
    } catch (error) {
      caught = error;
    }
    expectSafeError(caught, "invalid_tree");
    expect(`${(caught as Error).message}\n${(caught as Error).stack}`).not.toContain("filtering not recognized");
  });

  it("aborts a slow object writer in flight at the object-database cap and cleans the checkout", async () => {
    const root = await mkdtemp(join(tmpdir(), "oh-my-scan-watchdog-test-"));
    temporaryDirectories.push(root);
    const sha = "a".repeat(40);
    let maximumWritten = 0;
    let fetchAbortObserved = false;
    const runner = new CallbackProcessRunner(async (request) => {
      if (request.args.includes("init") && request.args.includes("--bare")) {
        const gitDirectory = request.args.at(-1);
        expect(gitDirectory).toBeDefined();
        await mkdir(join(gitDirectory ?? "", "objects", "pack"), { recursive: true });
      }
      if (request.args.includes("fetch")) {
        const gitDirectoryIndex = request.args.indexOf("--git-dir");
        const gitDirectory = request.args[gitDirectoryIndex + 1];
        const signal = request.signal;
        expect(gitDirectory).toBeDefined();
        expect(signal).toBeDefined();
        const packPath = join(gitDirectory ?? "", "objects", "pack", "incoming.pack");
        for (let size = 256; size <= 64_000; size += 256) {
          if (signal?.aborted === true) {
            fetchAbortObserved = true;
            throw new ProcessRunError("aborted");
          }
          await writeFile(packPath, Buffer.alloc(size, 97));
          maximumWritten = size;
          await delay(4);
        }
        throw new Error("watchdog did not abort the fetch");
      }
      return { exitCode: 0, stderr: "", stdout: "" };
    });
    const adapter = new GitSourceAdapter(options(runner, root, { maxObjectDatabaseBytes: 1_024 }));

    await expect(adapter.materializeCommit(CANONICAL_URL, sha, WORKSPACE)).rejects.toMatchObject({ code: "repository_limit" });
    expect(fetchAbortObserved).toBe(true);
    expect(maximumWritten).toBeGreaterThan(1_024);
    expect(maximumWritten).toBeLessThan(8_192);
    expect((await readdir(root)).filter((name) => name.startsWith("oh-my-scan-git-"))).toEqual([]);
  });

  it("keeps caller cancellation distinct from the object-database watchdog", async () => {
    const root = await mkdtemp(join(tmpdir(), "oh-my-scan-watchdog-abort-test-"));
    temporaryDirectories.push(root);
    const sha = "a".repeat(40);
    let markFetchStarted: (() => void) | undefined;
    const fetchStarted = new Promise<void>((resolveStarted) => {
      markFetchStarted = resolveStarted;
    });
    const runner = new CallbackProcessRunner(async (request) => {
      if (request.args.includes("init") && request.args.includes("--bare")) {
        const gitDirectory = request.args.at(-1);
        expect(gitDirectory).toBeDefined();
        await mkdir(join(gitDirectory ?? "", "objects", "pack"), { recursive: true });
      }
      if (request.args.includes("fetch")) {
        const signal = request.signal;
        expect(signal).toBeDefined();
        markFetchStarted?.();
        await new Promise<void>((_resolve, reject) => {
          signal?.addEventListener("abort", () => reject(new ProcessRunError("aborted")), { once: true });
        });
      }
      return { exitCode: 0, stderr: "", stdout: "" };
    });
    const controller = new AbortController();
    const adapter = new GitSourceAdapter(options(runner, root, { maxObjectDatabaseBytes: 1_024 }));
    const materialization = adapter.materializeCommit(CANONICAL_URL, sha, WORKSPACE, controller.signal);
    await fetchStarted;
    controller.abort("private caller reason");

    await expect(materialization).rejects.toMatchObject({ code: "aborted" });
    expect((await readdir(root)).filter((name) => name.startsWith("oh-my-scan-git-"))).not.toEqual([]);
    await adapter.cleanupWorkspace(WORKSPACE);
    expect((await readdir(root)).filter((name) => name.startsWith("oh-my-scan-git-"))).toEqual([]);
  });

  it("removes only an aborted scan-source generation and preserves an overlapping source checkout", async () => {
    const fixture = await createRepositoryFixture();
    const sourceOwner = { kind: "scan_source", scanId: 404 } as const;
    const activeAdapter = new GitSourceAdapter(options(
      new LocalRemoteProcessRunner(fixture.remote),
      fixture.root,
    ));
    const active = await activeAdapter.materializeCommit(
      CANONICAL_URL,
      fixture.firstCommit,
      sourceOwner,
    );
    let markFetchStarted!: () => void;
    const fetchStarted = new Promise<void>((resolveStarted) => { markFetchStarted = resolveStarted; });
    const abortingRunner = new CallbackProcessRunner(async (request) => {
      if (request.args.includes("init") && request.args.includes("--bare")) {
        const gitDirectory = request.args.at(-1)!;
        await mkdir(join(gitDirectory, "objects", "pack"), { recursive: true });
      }
      if (request.args.includes("fetch")) {
        markFetchStarted();
        await new Promise<void>((_resolve, reject) => {
          request.signal?.addEventListener(
            "abort",
            () => reject(new ProcessRunError("aborted")),
            { once: true },
          );
        });
      }
      return { exitCode: 0, stdout: "", stderr: "" };
    });
    const abortingAdapter = new GitSourceAdapter(options(abortingRunner, fixture.root));
    const controller = new AbortController();
    const interrupted = abortingAdapter.materializeCommit(
      CANONICAL_URL,
      fixture.firstCommit,
      sourceOwner,
      controller.signal,
    );
    await fetchStarted;
    controller.abort();

    await expect(interrupted).rejects.toMatchObject({ code: "aborted" });
    const generations = (await readdir(fixture.root)).filter((name) =>
      name.startsWith("oh-my-scan-git-scan-source-404-checkout-"));
    expect(generations).toHaveLength(1);
    await expect(activeAdapter.buildRepositorySource(active)).resolves.toContain("const vulnerable = true;");
    await active.cleanup();
    expect((await readdir(fixture.root)).filter((name) =>
      name.startsWith("oh-my-scan-git-scan-source-404-checkout-"))).toEqual([]);
  });

  it("interrupts a real large-tree fetch before its full metadata pack is stored", async () => {
    const fixture = await createRepositoryFixture();
    const entryCount = 10_000;
    const entropy = randomBytes(entryCount * 16).toString("hex");
    await Promise.all(Array.from({ length: entryCount }, async (_value, index) => {
      const suffix = entropy.slice(index * 32, (index + 1) * 32);
      await writeFile(
        join(fixture.work, `entry-${String(index).padStart(5, "0")}-${suffix}.txt`),
        "",
      );
    }));
    runGit(fixture.work, ["add", "."]);
    runGit(fixture.work, ["commit", "-m", "large metadata tree"]);
    const commit = runGit(fixture.work, ["rev-parse", "HEAD"]);
    runGit(fixture.work, ["push", "origin", "main"]);

    const baseline = join(fixture.root, "baseline.git");
    runGit(fixture.root, ["init", "--bare", baseline]);
    runGit(fixture.root, ["--git-dir", baseline, "remote", "add", "origin", fixture.remote]);
    runGit(fixture.root, ["--git-dir", baseline, "config", "core.repositoryFormatVersion", "1"]);
    runGit(fixture.root, ["--git-dir", baseline, "config", "extensions.partialClone", "origin"]);
    runGit(fixture.root, ["--git-dir", baseline, "config", "remote.origin.promisor", "true"]);
    runGit(fixture.root, ["--git-dir", baseline, "config", "remote.origin.partialCloneFilter", "blob:none"]);
    runGit(fixture.root, [
      "-c", "protocol.file.allow=always",
      "--git-dir", baseline,
      "fetch", "--quiet", "--no-tags", "--filter=blob:none", "origin", commit,
    ]);
    const completeMetadataBytes = await directoryBytes(join(baseline, "objects"));
    await rm(baseline, { force: true, recursive: true });
    const objectDatabaseCap = Math.max(4_096, Math.floor(completeMetadataBytes / 8));
    const runner = new PeakTrackingLocalRemoteProcessRunner(fixture.remote);
    const adapter = new GitSourceAdapter(options(runner, fixture.root, {
      maxObjectDatabaseBytes: objectDatabaseCap,
      maxRepositoryFiles: entryCount,
    }));

    await expect(adapter.materializeCommit(CANONICAL_URL, commit, WORKSPACE)).rejects.toMatchObject({ code: "repository_limit" });
    expect(completeMetadataBytes).toBeGreaterThan(objectDatabaseCap * 2);
    expect(runner.abortedFetches).toBe(1);
    expect(runner.peakObjectDatabaseBytes).toBeGreaterThan(objectDatabaseCap);
    expect(runner.peakObjectDatabaseBytes).toBeLessThan(completeMetadataBytes);
    expect((await readdir(fixture.root)).filter((name) => name.startsWith("oh-my-scan-git-"))).toEqual([]);
  }, 20_000);

  it("maps oversized tree metadata output to the repository-limit contract", async () => {
    const sha = "a".repeat(40);
    const success = { exitCode: 0, stderr: "", stdout: "" };
    const outcomes: Array<ProcessResult | Error> = [
      success,
      success,
      success,
      success,
      success,
      success,
      success,
      { exitCode: 0, stderr: "", stdout: `${sha}\n` },
      new ProcessRunError("output_limit"),
    ];
    const calls: ProcessRequest[] = [];
    const runner = new CallbackProcessRunner(async (request) => {
      calls.push(request);
      if (request.args.includes("init") && request.args.includes("--bare")) {
        const gitDirectory = request.args.at(-1);
        expect(gitDirectory).toBeDefined();
        await mkdir(join(gitDirectory ?? "", "objects"), { recursive: true });
      }
      const outcome = outcomes.shift();
      if (outcome instanceof Error) {
        throw outcome;
      }
      if (outcome === undefined) {
        throw new Error("unexpected call");
      }
      return outcome;
    });
    const adapter = new GitSourceAdapter(options(runner));

    await expect(adapter.materializeCommit(CANONICAL_URL, sha, WORKSPACE)).rejects.toMatchObject({ code: "repository_limit" });
    expect(calls.at(-1)?.args).toContain("ls-tree");
  });

  it("rejects repository-model source that cannot fit without truncation", async () => {
    const fixture = await createRepositoryFixture();
    const adapter = new GitSourceAdapter(options(
      new LocalRemoteProcessRunner(fixture.remote),
      fixture.root,
      { maxSourceContextBytes: 150 },
    ));
    const checkout = await adapter.materializeCommit(CANONICAL_URL, fixture.firstCommit, WORKSPACE);
    await expect(adapter.buildRepositorySource(checkout)).rejects.toMatchObject({ code: "source_limit" });
    await expect(adapter.buildRepositorySource(checkout)).rejects.toMatchObject({ code: "source_limit" });
    await checkout.cleanup();
  });

  it("serializes many escaped and non-ASCII files linearly at the exact UTF-8 byte bound", async () => {
    const fixture = await createRepositoryFixture();
    const bulkDirectory = join(fixture.work, "bulk");
    await mkdir(bulkDirectory);
    const bulkFiles = Array.from({ length: 2_000 }, (_, index) => ({
      path: `bulk/${index.toString().padStart(4, "0")}-δ.ts`,
      content: `const value = "quoted-${index}"; // \\ Привет 😀\n`,
    }));
    for (let offset = 0; offset < bulkFiles.length; offset += 100) {
      await Promise.all(bulkFiles.slice(offset, offset + 100).map(({ path, content }) => (
        writeFile(join(fixture.work, path), content, "utf8")
      )));
    }
    runGit(fixture.work, ["add", "bulk"]);
    runGit(fixture.work, ["commit", "-m", "many escaped files"]);
    const commit = runGit(fixture.work, ["rev-parse", "HEAD"]);
    runGit(fixture.work, ["push", "origin", "main"]);
    const expectedFiles = [
      { path: ".gitattributes", content: "*.txt filter=hostile\n", truncated: false as const },
      { path: "README.md", content: "# Safe fixture\n", truncated: false as const },
      ...bulkFiles.map((file) => ({ ...file, truncated: false as const })),
      { path: "later.ts", content: "only second commit\n", truncated: false as const },
      { path: "src/app.ts", content: "new-head\nconst vulnerable = false;\n", truncated: false as const },
    ];
    const expected = JSON.stringify({ files: expectedFiles });
    const exactBytes = Buffer.byteLength(expected, "utf8");
    const adapter = new GitSourceAdapter(options(
      new LocalRemoteProcessRunner(fixture.remote),
      fixture.root,
      {
        maxRepositoryFiles: 2_100,
        maxRepositoryBytes: 2_000_000,
        maxSourceContextBytes: exactBytes,
      },
    ));
    const checkout = await adapter.materializeCommit(CANONICAL_URL, commit, WORKSPACE);
    const started = performance.now();
    await expect(adapter.buildRepositorySource(checkout)).resolves.toBe(expected);
    expect(performance.now() - started).toBeLessThan(5_000);
    await checkout.cleanup();

    const belowLimit = new GitSourceAdapter(options(
      new LocalRemoteProcessRunner(fixture.remote),
      fixture.root,
      {
        maxRepositoryFiles: 2_100,
        maxRepositoryBytes: 2_000_000,
        maxSourceContextBytes: exactBytes - 1,
      },
    ));
    const second = await belowLimit.materializeCommit(
      CANONICAL_URL,
      commit,
      { kind: "project", projectId: 2 },
    );
    await expect(belowLimit.buildRepositorySource(second)).rejects.toMatchObject({ code: "source_limit" });
    await second.cleanup();
  }, 30_000);

  it("rejects oversized excerpt lines and an already-cleaned or foreign checkout", async () => {
    const fixture = await createRepositoryFixture();
    await writeFile(join(fixture.work, "long.ts"), `${"x".repeat(4_001)}\n`, "utf8");
    runGit(fixture.work, ["add", "long.ts"]);
    runGit(fixture.work, ["commit", "-m", "long line"]);
    const commit = runGit(fixture.work, ["rev-parse", "HEAD"]);
    runGit(fixture.work, ["push", "origin", "main"]);
    const adapter = new GitSourceAdapter(options(new LocalRemoteProcessRunner(fixture.remote), fixture.root));
    const checkout = await adapter.materializeCommit(CANONICAL_URL, commit, WORKSPACE);
    await expect(adapter.loadFindingSourceExcerpts(checkout, finding("long.ts", 1))).rejects.toMatchObject({ code: "source_limit" });
    await checkout.cleanup();
    await expect(adapter.buildRepositorySource(checkout)).rejects.toMatchObject({ code: "invalid_source" });
    await expect(adapter.buildRepositorySource({
      rootPath: fixture.work,
      commitSha: commit,
      cleanup: async () => undefined,
    })).rejects.toMatchObject({ code: "invalid_source" });
  });

  it("returns at most 41 lines centered deterministically around the requested location", async () => {
    const fixture = await createRepositoryFixture();
    const sixtyLines = Array.from({ length: 60 }, (_, index) => `line-${index + 1}`).join("\n");
    await writeFile(join(fixture.work, "many-lines.ts"), `${sixtyLines}\n`, "utf8");
    runGit(fixture.work, ["add", "many-lines.ts"]);
    runGit(fixture.work, ["commit", "-m", "many lines"]);
    const commit = runGit(fixture.work, ["rev-parse", "HEAD"]);
    runGit(fixture.work, ["push", "origin", "main"]);
    const adapter = new GitSourceAdapter(options(new LocalRemoteProcessRunner(fixture.remote), fixture.root));
    const checkout = await adapter.materializeCommit(CANONICAL_URL, commit, WORKSPACE);
    const excerpts = await adapter.loadFindingSourceExcerpts(checkout, finding("many-lines.ts", 40));
    expect(excerpts[0]).toMatchObject({ startLine: 20 });
    expect(excerpts[0]?.lines).toHaveLength(41);
    expect(excerpts[0]?.lines[20]).toBe("line-40");
    await checkout.cleanup();
  });

  it("detects same-size source mutation using the materialized digest", async () => {
    const fixture = await createRepositoryFixture();
    const adapter = new GitSourceAdapter(options(new LocalRemoteProcessRunner(fixture.remote), fixture.root));
    const checkout = await adapter.materializeCommit(CANONICAL_URL, fixture.firstCommit, WORKSPACE);
    const sourceDirectory = join(checkout.rootPath, "src");
    const sourceFile = join(sourceDirectory, "app.ts");
    await chmod(sourceDirectory, 0o755);
    await chmod(sourceFile, 0o644);
    const original = await readFile(sourceFile, "utf8");
    await writeFile(sourceFile, original.replace("first", "other"), "utf8");
    await expect(adapter.loadFindingSourceExcerpts(checkout, finding())).rejects.toMatchObject({ code: "invalid_source" });
    await checkout.cleanup();
  });

  it("rejects runtime mutation of the checkout commit identity", async () => {
    const fixture = await createRepositoryFixture();
    const adapter = new GitSourceAdapter(options(new LocalRemoteProcessRunner(fixture.remote), fixture.root));
    const checkout = await adapter.materializeCommit(CANONICAL_URL, fixture.firstCommit, WORKSPACE);
    Object.defineProperty(checkout, "commitSha", { configurable: true, value: fixture.secondCommit });
    await expect(adapter.buildRepositorySource(checkout)).rejects.toMatchObject({ code: "invalid_source" });
    await checkout.cleanup();
  });

  it("does not execute repository hooks or filter commands", async () => {
    const fixture = await createRepositoryFixture();
    const marker = join(fixture.root, "must-not-exist");
    const hook = join(fixture.work, ".git", "hooks", "post-checkout");
    await mkdir(dirname(hook), { recursive: true });
    await writeFile(hook, `#!/bin/sh\ntouch '${marker}'\n`, { mode: 0o755 });
    runGit(fixture.work, ["config", "filter.hostile.smudge", `touch '${marker}'`]);
    const adapter = new GitSourceAdapter(options(new LocalRemoteProcessRunner(fixture.remote), fixture.root));
    const checkout = await adapter.materializeCommit(CANONICAL_URL, fixture.firstCommit, WORKSPACE);
    await expect(lstat(marker)).rejects.toMatchObject({ code: "ENOENT" });
    await checkout.cleanup();
  });

  it("rejects repository attributes that transform fixed-commit blob bytes", async () => {
    const fixture = await createRepositoryFixture();
    await writeFile(join(fixture.work, ".gitattributes"), "transform.txt text eol=crlf\n", "utf8");
    await writeFile(join(fixture.work, "transform.txt"), "line-one\nline-two\n", "utf8");
    runGit(fixture.work, ["add", ".gitattributes", "transform.txt"]);
    runGit(fixture.work, ["commit", "-m", "working tree transform"]);
    const commit = runGit(fixture.work, ["rev-parse", "HEAD"]);
    runGit(fixture.work, ["push", "origin", "main"]);
    const adapter = new GitSourceAdapter(options(new LocalRemoteProcessRunner(fixture.remote), fixture.root));

    await expect(adapter.materializeCommit(CANONICAL_URL, commit, WORKSPACE)).rejects.toMatchObject({ code: "invalid_tree" });
  });
});
