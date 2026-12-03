import { constants as fsConstants, watch, type FSWatcher } from "node:fs";
import {
  chmod,
  lstat,
  mkdir,
  open,
  opendir,
  readFile,
  readdir,
  realpath,
  rm,
  writeFile,
} from "node:fs/promises";
import { createHash, randomUUID } from "node:crypto";
import { tmpdir } from "node:os";
import { basename, dirname, join, relative, resolve, sep } from "node:path";
import {
  MAX_SOURCE_CONTEXT_BYTES,
  MAX_SOURCE_EXCERPT_LINES,
  MAX_SOURCE_LINE_LENGTH,
  commitShaSchema,
  normalizedFindingEvidenceStructuralSchema,
  publicGitHubUrlInputSchema,
  repositoryPathSchema,
  sourceContextSchema,
  sourceExcerptSchema,
  type NormalizedFindingEvidence,
  type SourceContext,
  type SourceExcerpt,
} from "../../../shared/domain.js";
import type {
  ProcessResult,
  ProcessRunnerPort,
  RepositorySourcePort,
  SourceCheckout,
  SourceCheckoutFile,
  SourceWorkspaceOwner,
} from "../../ports.js";
import { ProcessRunError } from "../../process/errors.js";
import { RepositorySourceError, type RepositorySourceErrorCode } from "./errors.js";

const TREE_RECORD = /^(100644|100755) blob ([0-9a-f]{40})\t([^\0]+)$/u;
const TEXT_DECODER = new TextDecoder("utf-8", { fatal: true });
const SOURCE_WINDOW_RADIUS = Math.floor((MAX_SOURCE_EXCERPT_LINES - 1) / 2);
const MAX_HYDRATION_ROUNDS = 64;
const OBJECT_DATABASE_WATCH_INTERVAL_MS = 2;
const WORKSPACE_MARKER = ".oh-my-scan-workspace.json";
const WORKSPACE_GENERATION = /^[0-9a-f]{32}-[1-9a-z][0-9a-z]*$/u;
const WINDOWS_RESERVED = /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?$/iu;
const abortSignalAbortedGetter = Object.getOwnPropertyDescriptor(AbortSignal.prototype, "aborted")?.get;
const addEventListenerIntrinsic = EventTarget.prototype.addEventListener;
const removeEventListenerIntrinsic = EventTarget.prototype.removeEventListener;

interface TreeEntry {
  path: string;
  objectId: string;
  mode: SourceCheckoutFile["mode"];
}

type SourceLocation = NormalizedFindingEvidence["primaryLocation"];

interface HydratedTreeEntry extends TreeEntry {
  declaredBytes: number;
}

interface MaterializedEntry extends HydratedTreeEntry {
  actualBytes: number;
  digest: string;
  text: boolean;
}

interface GitRunOptions {
  stdin?: string;
  disableLazyFetch?: boolean;
}

export interface GitSourceAdapterOptions {
  processRunner: ProcessRunnerPort;
  gitExecutable: string;
  commandTimeoutMs: number;
  maxProcessInputBytes: number;
  maxProcessOutputBytes: number;
  maxObjectDatabaseBytes: number;
  maxRepositoryBytes: number;
  maxRepositoryFiles: number;
  maxSourceContextBytes: number;
  temporaryRoot?: string;
}

const byteLength = (value: string): number => Buffer.byteLength(value, "utf8");

function sha256(value: Buffer): string {
  return createHash("sha256").update(value).digest("hex");
}

function gitBlobObjectId(value: Buffer): string {
  const header = Buffer.from(`blob ${value.byteLength}\0`, "utf8");
  return createHash("sha1").update(header).update(value).digest("hex");
}

function throwIfAborted(signal?: AbortSignal): void {
  if (signal === undefined) {
    return;
  }
  try {
    if (abortSignalAbortedGetter === undefined || Reflect.apply(abortSignalAbortedGetter, signal, []) === true) {
      throw new RepositorySourceError("aborted");
    }
  } catch (error) {
    if (error instanceof RepositorySourceError) {
      throw error;
    }
    throw new RepositorySourceError("invalid_source");
  }
}

function readSignalAborted(signal: AbortSignal): boolean {
  if (abortSignalAbortedGetter === undefined) {
    throw new RepositorySourceError("invalid_source");
  }
  try {
    return Reflect.apply(abortSignalAbortedGetter, signal, []) as boolean;
  } catch {
    throw new RepositorySourceError("invalid_source");
  }
}

function addAbortListener(signal: AbortSignal, listener: () => void): void {
  try {
    Reflect.apply(addEventListenerIntrinsic, signal, ["abort", listener, { once: true }]);
  } catch {
    throw new RepositorySourceError("invalid_source");
  }
}

function removeAbortListener(signal: AbortSignal, listener: () => void): void {
  try {
    Reflect.apply(removeEventListenerIntrinsic, signal, ["abort", listener]);
  } catch {
    // The owned process has already settled; listener cleanup must not mask it.
  }
}

function sanitizeFailure(error: unknown, fallback: RepositorySourceErrorCode): RepositorySourceError {
  if (error instanceof RepositorySourceError) {
    return error;
  }
  if (error instanceof ProcessRunError && error.code === "aborted") {
    return new RepositorySourceError("aborted");
  }
  if (error instanceof ProcessRunError && error.code === "output_limit") {
    return new RepositorySourceError("repository_limit");
  }
  return new RepositorySourceError(fallback);
}

function canonicalRepositoryUrl(value: string): string {
  const parsed = publicGitHubUrlInputSchema.safeParse(value);
  if (!parsed.success) {
    throw new RepositorySourceError("invalid_repository");
  }
  return parsed.data;
}

function validateSafeTreePath(path: string): void {
  if (!repositoryPathSchema.safeParse(path).success || path.includes("\uFFFD")) {
    throw new RepositorySourceError("invalid_tree");
  }
  for (const segment of path.split("/")) {
    if (
      segment.normalize("NFC") !== segment
      || segment.toLowerCase() === ".git"
      || segment.endsWith(".")
      || segment.endsWith(" ")
      || WINDOWS_RESERVED.test(segment)
      || /[<>:"|?*]/u.test(segment)
    ) {
      throw new RepositorySourceError("invalid_tree");
    }
  }
}

function parseTree(value: string, maximumFiles: number): TreeEntry[] {
  if (value.includes("\uFFFD")) {
    throw new RepositorySourceError("invalid_tree");
  }
  const records = value === "" ? [] : value.split("\0");
  if (records.at(-1) === "") {
    records.pop();
  }
  const entries: TreeEntry[] = [];
  const identities = new Set<string>();
  for (const record of records) {
    const match = TREE_RECORD.exec(record);
    if (match === null) {
      throw new RepositorySourceError("invalid_tree");
    }
    const mode = match[1] as SourceCheckoutFile["mode"];
    const objectId = match[2] ?? "";
    const path = match[3] ?? "";
    validateSafeTreePath(path);
    const identity = path.normalize("NFC").toLowerCase();
    if (identities.has(identity)) {
      throw new RepositorySourceError("invalid_tree");
    }
    identities.add(identity);
    if (entries.length + 1 > maximumFiles) {
      throw new RepositorySourceError("repository_limit");
    }
    entries.push({ path, objectId, mode });
  }
  return entries.sort((left, right) => left.path < right.path ? -1 : left.path > right.path ? 1 : 0);
}

function parseDefaultCommit(output: string): string {
  const lines = output.endsWith("\n") ? output.slice(0, -1).split("\n") : output.split("\n");
  let commit: string | undefined;
  let symrefCount = 0;
  for (const line of lines) {
    if (/^ref: refs\/heads\/[^\t\r\n]+\tHEAD$/u.test(line)) {
      symrefCount += 1;
      continue;
    }
    const match = /^([0-9a-f]{40})\tHEAD$/u.exec(line);
    if (match !== null && commit === undefined) {
      commit = match[1];
      continue;
    }
    throw new RepositorySourceError("invalid_commit");
  }
  if (commit === undefined || symrefCount > 1 || lines.length > 2) {
    throw new RepositorySourceError("invalid_commit");
  }
  return commit;
}

function splitSourceLines(text: string): string[] {
  const lines = text.split(/\r\n|\n|\r/u);
  if (lines.length > 1 && lines.at(-1) === "") {
    lines.pop();
  }
  return lines;
}

async function removeTemporaryTree(path: string, signal?: AbortSignal): Promise<void> {
  throwIfAborted(signal);
  try {
    const info = await lstat(path);
    if (info.isDirectory() && !info.isSymbolicLink()) {
      await chmod(path, 0o700);
      const stream = await opendir(path);
      for await (const entry of stream) {
        throwIfAborted(signal);
        await removeTemporaryTree(join(path, entry.name), signal);
      }
    } else if (info.isFile()) {
      await chmod(path, 0o600);
    }
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") {
      throw error;
    }
  }
  throwIfAborted(signal);
  await rm(path, { force: true, recursive: true, maxRetries: 2 });
}

async function boundedDirectoryBytes(path: string, maximumBytes: number, concurrent = false): Promise<number> {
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
      let info;
      try {
        info = await lstat(absolute);
      } catch (error) {
        if (concurrent && (error as NodeJS.ErrnoException).code === "ENOENT") {
          continue;
        }
        throw error;
      }
      if (info.isSymbolicLink() || (!info.isDirectory() && !info.isFile())) {
        throw new RepositorySourceError("invalid_tree");
      }
      if (info.isDirectory()) {
        pending.push(absolute);
      } else {
        total += info.size;
        if (!Number.isSafeInteger(total) || total > maximumBytes) {
          throw new RepositorySourceError("repository_limit");
        }
      }
    }
  }
  return total;
}

class ObjectDatabaseWatchdog {
  private stopped = false;
  private timer: NodeJS.Timeout | undefined;
  private releaseDelay: (() => void) | undefined;
  private readonly watchers: FSWatcher[] = [];
  private readonly completion: Promise<void>;

  constructor(
    private readonly objectDirectory: string,
    private readonly maximumBytes: number,
    private readonly onLimit: () => void,
    private readonly onFailure: () => void,
  ) {
    this.watchDirectory(objectDirectory);
    this.watchDirectory(join(objectDirectory, "pack"));
    this.completion = this.run();
  }

  async stop(): Promise<void> {
    if (!this.stopped) {
      this.stopped = true;
      for (const watcher of this.watchers.splice(0)) {
        watcher.close();
      }
      if (this.timer !== undefined) {
        clearTimeout(this.timer);
        this.timer = undefined;
      }
      this.releaseDelay?.();
      this.releaseDelay = undefined;
    }
    await this.completion;
  }

  private watchDirectory(path: string): void {
    try {
      const watcher = watch(path, { persistent: false }, () => {
        this.releaseDelay?.();
      });
      watcher.on("error", () => {
        const index = this.watchers.indexOf(watcher);
        if (index >= 0) {
          this.watchers.splice(index, 1);
          watcher.close();
        }
      });
      this.watchers.push(watcher);
    } catch {
      // Polling remains active when directory notifications are unavailable.
    }
  }

  private async run(): Promise<void> {
    while (!this.stopped) {
      try {
        await boundedDirectoryBytes(this.objectDirectory, this.maximumBytes, true);
      } catch (error) {
        if (error instanceof RepositorySourceError && error.code === "repository_limit") {
          this.onLimit();
        } else {
          this.onFailure();
        }
        return;
      }
      await this.delay();
    }
  }

  private delay(): Promise<void> {
    if (this.stopped) {
      return Promise.resolve();
    }
    return new Promise((resolveDelay) => {
      const finish = (): void => {
        if (this.releaseDelay !== finish) {
          return;
        }
        this.releaseDelay = undefined;
        this.timer = undefined;
        resolveDelay();
      };
      this.releaseDelay = finish;
      this.timer = setTimeout(finish, OBJECT_DATABASE_WATCH_INTERVAL_MS);
    });
  }
}

class ManagedCheckout implements SourceCheckout {
  readonly entries: ReadonlyMap<string, MaterializedEntry>;
  readonly remediationFiles: readonly SourceCheckoutFile[];
  private cleaned = false;
  private readonly expectedCommitSha: string;

  constructor(
    readonly rootPath: string,
    readonly commitSha: string,
    readonly rootIdentity: string,
    entries: readonly MaterializedEntry[],
    private readonly owner: symbol,
    private readonly removeWorkspace: (signal?: AbortSignal) => Promise<void>,
  ) {
    this.entries = new Map(entries.map((entry) => [entry.path, entry]));
    this.remediationFiles = Object.freeze(entries.map((entry) => Object.freeze({
      path: entry.path,
      mode: entry.mode,
      size: entry.actualBytes,
      sha256: entry.digest,
      text: entry.text,
    })));
    this.expectedCommitSha = commitSha;
  }

  belongsTo(owner: symbol): boolean {
    return this.owner === owner && this.commitSha === this.expectedCommitSha;
  }

  isCleaned(): boolean {
    return this.cleaned;
  }

  async cleanup(signal?: AbortSignal): Promise<void> {
    if (this.cleaned) {
      return;
    }
    try {
      await this.removeWorkspace(signal);
      this.cleaned = true;
    } catch (error) {
      if (error instanceof RepositorySourceError && error.code === "aborted") throw error;
      throw new RepositorySourceError("cleanup_failed");
    }
  }
}

export class GitSourceAdapter implements RepositorySourcePort {
  private readonly owner = Symbol("GitSourceAdapter");
  private readonly temporaryRoot: string;
  private readonly generationNamespace = randomUUID().replaceAll("-", "");
  private generationSequence = 0;

  constructor(private readonly options: GitSourceAdapterOptions) {
    if (
      !Number.isSafeInteger(options.commandTimeoutMs) || options.commandTimeoutMs <= 0
      || !Number.isSafeInteger(options.maxProcessInputBytes) || options.maxProcessInputBytes <= 0
      || !Number.isSafeInteger(options.maxProcessOutputBytes) || options.maxProcessOutputBytes <= 0
      || !Number.isSafeInteger(options.maxObjectDatabaseBytes) || options.maxObjectDatabaseBytes <= 0
      || !Number.isSafeInteger(options.maxRepositoryBytes) || options.maxRepositoryBytes <= 0
      || !Number.isSafeInteger(options.maxRepositoryFiles) || options.maxRepositoryFiles <= 0
      || !Number.isSafeInteger(options.maxSourceContextBytes) || options.maxSourceContextBytes <= 0
      || options.maxSourceContextBytes > MAX_SOURCE_CONTEXT_BYTES
    ) {
      throw new RepositorySourceError("repository_limit");
    }
    this.temporaryRoot = resolve(options.temporaryRoot ?? tmpdir());
  }

  async resolveDefaultCommit(
    repositoryUrl: string,
    workspace: SourceWorkspaceOwner,
    signal?: AbortSignal,
  ): Promise<string> {
    let container: string | undefined;
    let commit: string;
    try {
      const url = canonicalRepositoryUrl(repositoryUrl);
      throwIfAborted(signal);
      container = await this.prepareWorkspace(workspace, "resolve", signal);
      const home = join(container, "home");
      await mkdir(home, { mode: 0o700 });
      const result = await this.runGit(container, home, ["ls-remote", "--symref", "--exit-code", url, "HEAD"], signal);
      if (result.exitCode !== 0) {
        throw new RepositorySourceError("unavailable");
      }
      commit = parseDefaultCommit(result.stdout);
    } catch (error) {
      const safe = sanitizeFailure(error, "unavailable");
      if (container !== undefined) {
        try {
          const cleanupSignal = this.canonicalWorkspace(workspace).kind === "scan_source"
            ? undefined
            : signal;
          await this.removeWorkspaceGeneration(container, workspace, "resolve", cleanupSignal);
        } catch {
          // Preserve the primary operation failure. Durable owners can recover
          // marker-valid remnants; scan_source already attempted fresh exact-
          // generation cleanup without touching an overlapping handle.
        }
      }
      throw safe;
    }
    try {
      const cleanupSignal = this.canonicalWorkspace(workspace).kind === "scan_source"
        ? undefined
        : signal;
      await this.removeWorkspaceGeneration(container, workspace, "resolve", cleanupSignal);
    } catch {
      throw new RepositorySourceError("cleanup_failed");
    }
    throwIfAborted(signal);
    return commit;
  }

  async materializeCommit(
    repositoryUrl: string,
    commitSha: string,
    workspace: SourceWorkspaceOwner,
    signal?: AbortSignal,
  ): Promise<SourceCheckout> {
    let container: string | undefined;
    try {
      const url = canonicalRepositoryUrl(repositoryUrl);
      const commit = commitShaSchema.safeParse(commitSha);
      if (!commit.success) {
        throw new RepositorySourceError("invalid_commit");
      }
      throwIfAborted(signal);
      container = await this.prepareWorkspace(workspace, "checkout", signal);
      const home = join(container, "home");
      const gitDirectory = join(container, "repository.git");
      const root = join(container, "source");
      await Promise.all([mkdir(home, { mode: 0o700 }), mkdir(root, { mode: 0o700 })]);

      await this.expectGit(container, home, ["init", "--bare", gitDirectory], signal, "unavailable");
      await this.expectGit(container, home, ["--git-dir", gitDirectory, "remote", "add", "origin", url], signal, "unavailable");
      await this.expectGit(container, home, [
        "--git-dir", gitDirectory, "config", "core.repositoryFormatVersion", "1",
      ], signal, "unavailable");
      await this.expectGit(container, home, [
        "--git-dir", gitDirectory, "config", "extensions.partialClone", "origin",
      ], signal, "unavailable");
      await this.expectGit(container, home, [
        "--git-dir", gitDirectory, "config", "remote.origin.promisor", "true",
      ], signal, "unavailable");
      await this.expectGit(container, home, [
        "--git-dir", gitDirectory, "config", "remote.origin.partialCloneFilter", "blob:none",
      ], signal, "unavailable");
      const filteredFetch = await this.expectBoundedFetch(container, home, gitDirectory, [
        "--git-dir", gitDirectory,
        "fetch", "--quiet", "--no-tags", "--no-recurse-submodules",
        "--no-auto-maintenance", "--no-auto-gc", "--depth=1",
        "--filter=blob:none", "origin", commit.data,
      ], signal, "unavailable");
      if (filteredFetch.stdout !== "" || filteredFetch.stderr !== "") {
        throw new RepositorySourceError("invalid_tree");
      }
      const verified = await this.expectGit(container, home, [
        "--git-dir", gitDirectory, "rev-parse", "--verify", "FETCH_HEAD^{commit}",
      ], signal, "invalid_commit");
      if (verified.stdout !== `${commit.data}\n` && verified.stdout !== commit.data) {
        throw new RepositorySourceError("invalid_commit");
      }
      const tree = await this.expectGit(container, home, [
        "--git-dir", gitDirectory, "ls-tree", "-r", "-z", commit.data,
      ], signal, "invalid_tree");
      if (tree.stderr !== "") {
        throw new RepositorySourceError("invalid_tree");
      }
      const treeEntries = parseTree(tree.stdout, this.options.maxRepositoryFiles);
      const entries = await this.hydrateBlobSizes(container, home, gitDirectory, commit.data, treeEntries, signal);
      await this.expectGit(
        container,
        home,
        ["--git-dir", gitDirectory, "read-tree", commit.data],
        signal,
        "invalid_tree",
        { disableLazyFetch: true },
      );
      await this.expectGit(container, home, [
        "--git-dir", gitDirectory,
        "--work-tree", root,
        "checkout-index", "--all", "--force", `--prefix=${root}${sep}`,
      ], signal, "invalid_tree", { disableLazyFetch: true });

      const materialized = await this.verifyMaterializedTree(root, entries, signal);
      await this.makeReadOnly(root, materialized, signal);
      const rootIdentity = await realpath(root);
      const generationPath = container;
      const checkout = new ManagedCheckout(
        rootIdentity,
        commit.data,
        rootIdentity,
        materialized,
        this.owner,
        (cleanupSignal) => this.removeWorkspaceGeneration(
          generationPath,
          workspace,
          "checkout",
          cleanupSignal,
        ),
      );
      container = undefined;
      return checkout;
    } catch (error) {
      const safe = sanitizeFailure(error, "unavailable");
      if (container !== undefined) {
        try {
          // HTTP source requests have no owner-wide recovery scavenger and may
          // overlap for the same scan. On their failure, remove only this
          // generation with a fresh signal so caller cancellation cannot turn
          // it into a leak. Durable project/scan processing owners retain their
          // interrupted generation for their existing recovery scavengers.
          const cleanupSignal = this.canonicalWorkspace(workspace).kind === "scan_source"
            ? undefined
            : signal;
          await this.removeWorkspaceGeneration(container, workspace, "checkout", cleanupSignal);
        } catch {
          // Preserve the primary operation failure. Durable owners can recover
          // marker-valid remnants; scan_source already attempted fresh exact-
          // generation cleanup without touching an overlapping handle.
        }
      }
      throw safe;
    }
  }

  async buildRepositorySource(checkout: SourceCheckout, signal?: AbortSignal): Promise<string> {
    try {
      const managed = await this.requireCheckout(checkout);
      const files: Array<{ path: string; content: string; truncated: false }> = [];
      let serializedBytes = byteLength('{"files":[]}');
      for (const entry of managed.entries.values()) {
        throwIfAborted(signal);
        if (!entry.text) {
          continue;
        }
        const content = await this.readVerifiedFile(managed, entry);
        throwIfAborted(signal);
        const serializedEntry = `{"path":${JSON.stringify(entry.path)},"content":${JSON.stringify(content)},"truncated":false}`;
        const nextBytes = serializedBytes
          + (files.length === 0 ? 0 : 1)
          + byteLength(serializedEntry);
        if (!Number.isSafeInteger(nextBytes) || nextBytes > this.options.maxSourceContextBytes) {
          throw new RepositorySourceError("source_limit");
        }
        files.push({ path: entry.path, content, truncated: false });
        serializedBytes = nextBytes;
      }
      throwIfAborted(signal);
      const output = JSON.stringify({ files });
      throwIfAborted(signal);
      if (byteLength(output) !== serializedBytes || serializedBytes > this.options.maxSourceContextBytes) {
        throw new RepositorySourceError("source_limit");
      }
      return output;
    } catch (error) {
      throw sanitizeFailure(error, "invalid_source");
    }
  }

  async cleanupWorkspace(workspace: SourceWorkspaceOwner, signal?: AbortSignal): Promise<void> {
    await this.validateTemporaryRoot();
    const canonicalWorkspace = this.canonicalWorkspace(workspace);
    let failure: unknown;
    const entries = await readdir(this.temporaryRoot, { withFileTypes: true });
    for (const entry of entries) {
      throwIfAborted(signal);
      for (const phase of ["resolve", "checkout"] as const) {
        const prefix = basename(this.workspaceGenerationPrefix(canonicalWorkspace, phase));
        if (!entry.name.startsWith(prefix)) continue;
        const generation = entry.name.slice(prefix.length);
        if (!WORKSPACE_GENERATION.test(generation)) continue;
        try {
          await this.removeWorkspaceGeneration(
            join(this.temporaryRoot, entry.name),
            canonicalWorkspace,
            phase,
            signal,
          );
        } catch (error) {
          if (error instanceof RepositorySourceError && error.code === "aborted") throw error;
          failure ??= error;
        }
      }
    }
    if (failure !== undefined) {
      if (failure instanceof RepositorySourceError && failure.code === "aborted") throw failure;
      throw new RepositorySourceError("cleanup_failed");
    }
  }

  async buildFindingSourceContext(
    checkout: SourceCheckout,
    finding: NormalizedFindingEvidence,
    signal?: AbortSignal,
  ): Promise<SourceContext> {
    const excerpts = await this.loadExcerpts(checkout, finding, signal);
    const parsed = sourceContextSchema.safeParse({ excerpts });
    if (!parsed.success || byteLength(JSON.stringify(parsed.data)) > this.options.maxSourceContextBytes) {
      throw new RepositorySourceError("source_limit");
    }
    return parsed.data;
  }

  async loadFindingSourceExcerpts(
    checkout: SourceCheckout,
    finding: NormalizedFindingEvidence,
    signal?: AbortSignal,
  ): Promise<readonly SourceExcerpt[]> {
    return this.loadExcerpts(checkout, finding, signal);
  }

  private async loadExcerpts(
    checkout: SourceCheckout,
    finding: NormalizedFindingEvidence,
    signal?: AbortSignal,
  ): Promise<SourceExcerpt[]> {
    try {
      const managed = await this.requireCheckout(checkout);
      const parsedFinding = normalizedFindingEvidenceStructuralSchema.safeParse(finding);
      if (!parsedFinding.success) {
        throw new RepositorySourceError("invalid_source");
      }
      const locations: SourceLocation[] = [parsedFinding.data.primaryLocation];
      for (const step of parsedFinding.data.trace ?? []) {
        locations.push(step.location);
      }
      const unique = new Map<string, SourceLocation>();
      for (const location of locations) {
        const key = JSON.stringify(location);
        if (!unique.has(key)) {
          unique.set(key, location);
        }
      }
      const excerpts: SourceExcerpt[] = [];
      for (const location of unique.values()) {
        throwIfAborted(signal);
        const entry = managed.entries.get(location.file);
        if (entry === undefined || !entry.text) {
          throw new RepositorySourceError("invalid_source");
        }
        const text = await this.readVerifiedFile(managed, entry);
        const lines = splitSourceLines(text);
        const referencedEndLine = location.endLine ?? location.line;
        const startWidth = lines[location.line - 1]?.length;
        const endWidth = lines[referencedEndLine - 1]?.length;
        if (
          location.line > lines.length
          || referencedEndLine > lines.length
          || startWidth === undefined
          || endWidth === undefined
          || (location.column !== undefined && location.column > startWidth + 1)
          || (location.endColumn !== undefined && location.endColumn > endWidth + 1)
        ) {
          throw new RepositorySourceError("invalid_source");
        }
        const startLine = Math.max(1, location.line - SOURCE_WINDOW_RADIUS);
        const endLine = Math.min(lines.length, startLine + MAX_SOURCE_EXCERPT_LINES - 1);
        const excerptLines = lines.slice(startLine - 1, endLine);
        if (excerptLines.some((line) => line.length > MAX_SOURCE_LINE_LENGTH)) {
          throw new RepositorySourceError("source_limit");
        }
        const parsed = sourceExcerptSchema.safeParse({ location, startLine, lines: excerptLines });
        if (!parsed.success) {
          throw new RepositorySourceError("invalid_source");
        }
        excerpts.push(parsed.data);
      }
      if (byteLength(JSON.stringify({ excerpts })) > this.options.maxSourceContextBytes) {
        throw new RepositorySourceError("source_limit");
      }
      return excerpts;
    } catch (error) {
      throw sanitizeFailure(error, "invalid_source");
    }
  }

  private canonicalWorkspace(workspace: SourceWorkspaceOwner): SourceWorkspaceOwner {
    const record = workspace as unknown as Record<string, unknown>;
    if (
      typeof record === "object"
      && record !== null
      && record.kind === "project"
      && Object.keys(record).sort().join(",") === "kind,projectId"
      && Number.isSafeInteger(record.projectId)
      && (record.projectId as number) > 0
    ) {
      return { kind: "project", projectId: record.projectId as number };
    }
    if (
      typeof record === "object"
      && record !== null
      && (record.kind === "scan_processing" || record.kind === "scan_source")
      && Object.keys(record).sort().join(",") === "kind,scanId"
      && Number.isSafeInteger(record.scanId)
      && (record.scanId as number) > 0
    ) {
      return { kind: record.kind, scanId: record.scanId as number };
    }
    throw new RepositorySourceError("invalid_source");
  }

  private workspaceIdentity(workspace: SourceWorkspaceOwner): string {
    const canonical = this.canonicalWorkspace(workspace);
    if (canonical.kind === "project") return `project-${canonical.projectId}`;
    return canonical.kind === "scan_processing"
      ? `scan-processing-${canonical.scanId}`
      : `scan-source-${canonical.scanId}`;
  }

  private workspaceGenerationPrefix(
    workspace: SourceWorkspaceOwner,
    phase: "resolve" | "checkout",
  ): string {
    return join(this.temporaryRoot, `oh-my-scan-git-${this.workspaceIdentity(workspace)}-${phase}-`);
  }

  private workspaceMarker(
    workspace: SourceWorkspaceOwner,
    phase: "resolve" | "checkout",
    generation: string,
  ): string {
    return JSON.stringify({ owner: this.canonicalWorkspace(workspace), phase, generation });
  }

  private async validateTemporaryRoot(): Promise<void> {
    const info = await lstat(this.temporaryRoot);
    const canonical = await realpath(this.temporaryRoot);
    if (!info.isDirectory() || info.isSymbolicLink() || canonical !== this.temporaryRoot) {
      throw new RepositorySourceError("cleanup_failed");
    }
  }

  private async prepareWorkspace(
    workspace: SourceWorkspaceOwner,
    phase: "resolve" | "checkout",
    signal?: AbortSignal,
  ): Promise<string> {
    await this.validateTemporaryRoot();
    throwIfAborted(signal);
    const prefix = this.workspaceGenerationPrefix(workspace, phase);
    this.generationSequence += 1;
    if (!Number.isSafeInteger(this.generationSequence)) {
      throw new RepositorySourceError("cleanup_failed");
    }
    const generation = `${this.generationNamespace}-${this.generationSequence.toString(36)}`;
    let path: string | undefined;
    let created = false;
    let markerCreated = false;
    try {
      path = `${prefix}${generation}`;
      await mkdir(path, { mode: 0o700 });
      created = true;
      await writeFile(
        join(path, WORKSPACE_MARKER),
        this.workspaceMarker(workspace, phase, generation),
        { encoding: "utf8", flag: "wx", mode: 0o600 },
      );
      markerCreated = true;
      throwIfAborted(signal);
      return path;
    } catch (error) {
      const interrupted = error instanceof RepositorySourceError && error.code === "aborted";
      const sourceRequest = this.canonicalWorkspace(workspace).kind === "scan_source";
      if (created && path !== undefined && (!interrupted || sourceRequest)) {
        try {
          // The directory is safe to remove only because this invocation's
          // mkdir succeeded. A predicted pre-existing path must never be
          // touched, whether or not it carries a valid marker.
          if (markerCreated) {
            await this.removeWorkspaceGeneration(path, workspace, phase, sourceRequest ? undefined : signal);
          } else {
            await removeTemporaryTree(path);
          }
        } catch {
          throw new RepositorySourceError("cleanup_failed");
        }
      }
      throw error;
    }
  }

  private async removeWorkspaceGeneration(
    path: string,
    workspace: SourceWorkspaceOwner,
    phase: "resolve" | "checkout",
    signal?: AbortSignal,
  ): Promise<void> {
    await this.validateTemporaryRoot();
    throwIfAborted(signal);
    const prefix = basename(this.workspaceGenerationPrefix(workspace, phase));
    const name = basename(path);
    const generation = name.startsWith(prefix) ? name.slice(prefix.length) : "";
    if (
      dirname(path) !== this.temporaryRoot
      || !WORKSPACE_GENERATION.test(generation)
      || path !== join(this.temporaryRoot, name)
    ) {
      throw new RepositorySourceError("cleanup_failed");
    }
    let info;
    try {
      info = await lstat(path);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return;
      throw error;
    }
    if (!info.isDirectory() || info.isSymbolicLink()) {
      throw new RepositorySourceError("cleanup_failed");
    }
    let marker: string;
    try {
      const markerPath = join(path, WORKSPACE_MARKER);
      const markerInfo = await lstat(markerPath);
      if (!markerInfo.isFile() || markerInfo.isSymbolicLink() || markerInfo.size > 1_024) {
        throw new RepositorySourceError("cleanup_failed");
      }
      marker = await readFile(markerPath, "utf8");
    } catch {
      throw new RepositorySourceError("cleanup_failed");
    }
    if (marker !== this.workspaceMarker(workspace, phase, generation)) {
      throw new RepositorySourceError("cleanup_failed");
    }
    const stream = await opendir(path);
    for await (const entry of stream) {
      throwIfAborted(signal);
      if (entry.name !== WORKSPACE_MARKER) {
        await removeTemporaryTree(join(path, entry.name), signal);
      }
    }
    throwIfAborted(signal);
    await rm(join(path, WORKSPACE_MARKER), { force: true });
    await rm(path, { force: true, recursive: true, maxRetries: 2 });
  }

  private async requireCheckout(checkout: SourceCheckout): Promise<ManagedCheckout> {
    if (!(checkout instanceof ManagedCheckout) || !checkout.belongsTo(this.owner) || checkout.isCleaned()) {
      throw new RepositorySourceError("invalid_source");
    }
    let identity: string;
    try {
      identity = await realpath(checkout.rootPath);
    } catch {
      throw new RepositorySourceError("invalid_source");
    }
    if (identity !== checkout.rootIdentity || commitShaSchema.safeParse(checkout.commitSha).success === false) {
      throw new RepositorySourceError("invalid_source");
    }
    return checkout;
  }

  private async readVerifiedFile(checkout: ManagedCheckout, entry: MaterializedEntry): Promise<string> {
    const path = resolve(checkout.rootPath, ...entry.path.split("/"));
    if (!path.startsWith(`${checkout.rootIdentity}${sep}`)) {
      throw new RepositorySourceError("invalid_source");
    }
    let resolvedPath: string;
    try {
      resolvedPath = await realpath(path);
    } catch {
      throw new RepositorySourceError("invalid_source");
    }
    if (resolvedPath !== path || !resolvedPath.startsWith(`${checkout.rootIdentity}${sep}`)) {
      throw new RepositorySourceError("invalid_source");
    }
    let handle;
    try {
      handle = await open(path, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0));
      const info = await handle.stat();
      if (!info.isFile() || info.size !== entry.actualBytes) {
        throw new RepositorySourceError("invalid_source");
      }
      const content = await handle.readFile();
      if (sha256(content) !== entry.digest) {
        throw new RepositorySourceError("invalid_source");
      }
      return TEXT_DECODER.decode(content);
    } catch (error) {
      throw sanitizeFailure(error, "invalid_source");
    } finally {
      await handle?.close().catch(() => undefined);
    }
  }

  private async verifyMaterializedTree(
    root: string,
    expected: readonly HydratedTreeEntry[],
    signal?: AbortSignal,
  ): Promise<MaterializedEntry[]> {
    const discovered = await this.walkFiles(root, signal);
    if (discovered.length !== expected.length) {
      throw new RepositorySourceError("invalid_tree");
    }
    const expectedByPath = new Map(expected.map((entry) => [entry.path, entry]));
    const materialized: MaterializedEntry[] = [];
    let actualTotal = 0;
    for (const path of discovered) {
      throwIfAborted(signal);
      const entry = expectedByPath.get(path);
      if (entry === undefined) {
        throw new RepositorySourceError("invalid_tree");
      }
      const absolute = resolve(root, ...path.split("/"));
      const content = await readFile(absolute);
      actualTotal += content.byteLength;
      if (actualTotal > this.options.maxRepositoryBytes) {
        throw new RepositorySourceError("repository_limit");
      }
      if (content.byteLength !== entry.declaredBytes || gitBlobObjectId(content) !== entry.objectId) {
        throw new RepositorySourceError("invalid_tree");
      }
      let text = false;
      if (!content.includes(0)) {
        try {
          TEXT_DECODER.decode(content);
          text = true;
        } catch {
          text = false;
        }
      }
      materialized.push({ ...entry, actualBytes: content.byteLength, digest: sha256(content), text });
    }
    return materialized;
  }

  private async hydrateBlobSizes(
    cwd: string,
    home: string,
    gitDirectory: string,
    commitSha: string,
    entries: readonly TreeEntry[],
    signal?: AbortSignal,
  ): Promise<HydratedTreeEntry[]> {
    if (entries.length === 0) {
      return [];
    }
    const initiallyLocal = await this.inspectLocalBlobs(cwd, home, gitDirectory, entries, signal);
    if ([...initiallyLocal.values()].some((size) => size !== undefined)) {
      throw new RepositorySourceError("invalid_tree");
    }

    const sizes = new Map<string, number>();
    let unknown = [...entries];
    let declaredTotal = 0;
    let hydrationRounds = 0;
    while (unknown.length > 0) {
      throwIfAborted(signal);
      hydrationRounds += 1;
      if (hydrationRounds > MAX_HYDRATION_ROUNDS) {
        throw new RepositorySourceError("repository_limit");
      }
      const remainingBudget = this.options.maxRepositoryBytes - declaredTotal;
      const threshold = Math.floor(remainingBudget / unknown.length) + 1;
      if (!Number.isSafeInteger(threshold) || threshold <= 0) {
        throw new RepositorySourceError("repository_limit");
      }
      const hydration = await this.expectBoundedFetch(cwd, home, gitDirectory, [
        "--git-dir", gitDirectory,
        "fetch", "--quiet", "--no-tags", "--no-recurse-submodules",
        "--no-auto-maintenance", "--no-auto-gc", "--refetch",
        `--filter=blob:limit=${threshold}`, "origin", commitSha,
      ], signal, "invalid_tree");
      if (hydration.stdout !== "" || hydration.stderr !== "") {
        throw new RepositorySourceError("invalid_tree");
      }
      const inspected = await this.inspectLocalBlobs(cwd, home, gitDirectory, unknown, signal);
      const stillUnknown: TreeEntry[] = [];
      let hydratedThisRound = 0;
      for (const entry of unknown) {
        const declaredBytes = inspected.get(entry.objectId);
        if (declaredBytes === undefined) {
          stillUnknown.push(entry);
          continue;
        }
        if (declaredBytes >= threshold) {
          throw new RepositorySourceError("invalid_tree");
        }
        declaredTotal += declaredBytes;
        if (!Number.isSafeInteger(declaredTotal) || declaredTotal > this.options.maxRepositoryBytes) {
          throw new RepositorySourceError("repository_limit");
        }
        sizes.set(entry.objectId, declaredBytes);
        hydratedThisRound += 1;
      }
      if (hydratedThisRound === 0 && stillUnknown.length > 0) {
        throw new RepositorySourceError("repository_limit");
      }
      unknown = stillUnknown;
    }
    return entries.map((entry) => {
      const declaredBytes = sizes.get(entry.objectId);
      if (declaredBytes === undefined) {
        throw new RepositorySourceError("invalid_tree");
      }
      return { ...entry, declaredBytes };
    });
  }

  private async inspectLocalBlobs(
    cwd: string,
    home: string,
    gitDirectory: string,
    entries: readonly TreeEntry[],
    signal?: AbortSignal,
  ): Promise<ReadonlyMap<string, number | undefined>> {
    const objectIds = [...new Set(entries.map(({ objectId }) => objectId))];
    const input = `${objectIds.join("\n")}\n`;
    if (byteLength(input) > this.options.maxProcessInputBytes) {
      throw new RepositorySourceError("repository_limit");
    }
    const result = await this.expectGit(cwd, home, [
      "--git-dir", gitDirectory,
      "cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)",
    ], signal, "invalid_tree", { stdin: input, disableLazyFetch: true });
    if (result.stderr !== "") {
      throw new RepositorySourceError("invalid_tree");
    }
    const lines = result.stdout.endsWith("\n")
      ? result.stdout.slice(0, -1).split("\n")
      : result.stdout.split("\n");
    if (lines.length !== objectIds.length) {
      throw new RepositorySourceError("invalid_tree");
    }
    const sizes = new Map<string, number | undefined>();
    for (let index = 0; index < objectIds.length; index += 1) {
      const objectId = objectIds[index];
      const line = lines[index];
      if (objectId === undefined || line === undefined || sizes.has(objectId)) {
        throw new RepositorySourceError("invalid_tree");
      }
      if (line === `${objectId} missing`) {
        sizes.set(objectId, undefined);
        continue;
      }
      const match = new RegExp(`^${objectId} blob ([0-9]+)$`, "u").exec(line);
      const declaredBytes = match === null ? Number.NaN : Number(match[1]);
      if (!Number.isSafeInteger(declaredBytes) || declaredBytes < 0) {
        throw new RepositorySourceError("invalid_tree");
      }
      sizes.set(objectId, declaredBytes);
    }
    return sizes;
  }

  private async walkFiles(root: string, signal?: AbortSignal): Promise<string[]> {
    const files: string[] = [];
    const directories = [root];
    while (directories.length > 0) {
      throwIfAborted(signal);
      const directory = directories.pop();
      if (directory === undefined) {
        break;
      }
      const stream = await opendir(directory);
      for await (const entry of stream) {
        const absolute = join(directory, entry.name);
        const info = await lstat(absolute);
        if (info.isSymbolicLink() || (!info.isDirectory() && !info.isFile())) {
          throw new RepositorySourceError("invalid_tree");
        }
        if (info.isDirectory()) {
          directories.push(absolute);
        } else {
          const path = relative(root, absolute).split(sep).join("/");
          validateSafeTreePath(path);
          files.push(path);
          if (files.length > this.options.maxRepositoryFiles) {
            throw new RepositorySourceError("repository_limit");
          }
        }
      }
    }
    return files.sort((left, right) => left < right ? -1 : left > right ? 1 : 0);
  }

  private async makeReadOnly(
    root: string,
    entries: readonly MaterializedEntry[],
    signal?: AbortSignal,
  ): Promise<void> {
    for (const entry of entries) {
      throwIfAborted(signal);
      await chmod(resolve(root, ...entry.path.split("/")), 0o444);
    }
    const directories = [root];
    while (directories.length > 0) {
      const directory = directories.pop();
      if (directory === undefined) {
        break;
      }
      throwIfAborted(signal);
      const stream = await opendir(directory);
      for await (const entry of stream) {
        if (entry.isDirectory()) {
          directories.push(join(directory, entry.name));
        }
      }
      await chmod(directory, 0o555);
    }
  }

  private async expectGit(
    cwd: string,
    home: string,
    args: readonly string[],
    signal: AbortSignal | undefined,
    failureCode: RepositorySourceErrorCode,
    runOptions?: GitRunOptions,
  ): Promise<ProcessResult> {
    const result = await this.runGit(cwd, home, args, signal, runOptions);
    if (result.exitCode !== 0 || result.stderr.length > this.options.maxProcessOutputBytes) {
      throw new RepositorySourceError(failureCode);
    }
    return result;
  }

  private async expectBoundedFetch(
    cwd: string,
    home: string,
    gitDirectory: string,
    args: readonly string[],
    signal: AbortSignal | undefined,
    failureCode: RepositorySourceErrorCode,
  ): Promise<ProcessResult> {
    type AbortCause = "caller" | "limit" | "watchdog";
    const controller = new AbortController();
    let abortCause: AbortCause | undefined;
    const abort = (cause: AbortCause): void => {
      if (abortCause !== undefined) {
        return;
      }
      abortCause = cause;
      controller.abort();
    };
    const onCallerAbort = (): void => {
      abort("caller");
    };
    let callerListenerAttached = false;
    let watchdog: ObjectDatabaseWatchdog | undefined;
    try {
      if (signal !== undefined) {
        if (readSignalAborted(signal)) {
          throw new RepositorySourceError("aborted");
        }
        addAbortListener(signal, onCallerAbort);
        callerListenerAttached = true;
        if (readSignalAborted(signal)) {
          onCallerAbort();
        }
      }
      watchdog = new ObjectDatabaseWatchdog(
        join(gitDirectory, "objects"),
        this.options.maxObjectDatabaseBytes,
        () => abort("limit"),
        () => abort("watchdog"),
      );
      const result = await this.expectGit(cwd, home, args, controller.signal, failureCode);
      await boundedDirectoryBytes(join(gitDirectory, "objects"), this.options.maxObjectDatabaseBytes);
      await watchdog.stop();
      if (abortCause === "caller") {
        throw new RepositorySourceError("aborted");
      }
      if (abortCause === "limit") {
        throw new RepositorySourceError("repository_limit");
      }
      if (abortCause === "watchdog") {
        throw new RepositorySourceError("invalid_tree");
      }
      return result;
    } catch (error) {
      if (abortCause === "caller") {
        throw new RepositorySourceError("aborted");
      }
      if (abortCause === "limit") {
        throw new RepositorySourceError("repository_limit");
      }
      if (abortCause === "watchdog") {
        throw new RepositorySourceError("invalid_tree");
      }
      throw error;
    } finally {
      await watchdog?.stop();
      if (signal !== undefined && callerListenerAttached) {
        removeAbortListener(signal, onCallerAbort);
      }
    }
  }

  private async runGit(
    cwd: string,
    home: string,
    args: readonly string[],
    signal?: AbortSignal,
    runOptions: GitRunOptions = {},
  ): Promise<ProcessResult> {
    throwIfAborted(signal);
    try {
      return await this.options.processRunner.run({
        executable: this.options.gitExecutable,
        args: [
          "-c", "core.hooksPath=/dev/null",
          "-c", "credential.helper=",
          "-c", "protocol.file.allow=never",
          "-c", "protocol.ext.allow=never",
          "-c", "http.followRedirects=false",
          "-c", "submodule.recurse=false",
          "-c", "filter.lfs.smudge=",
          "-c", "filter.lfs.required=false",
          "-c", "core.autocrlf=false",
          ...args,
        ],
        cwd,
        environment: {
          GCM_INTERACTIVE: "Never",
          GIT_ASKPASS: join(home, "disabled-askpass"),
          GIT_CONFIG_GLOBAL: join(home, "disabled-gitconfig"),
          GIT_CONFIG_NOSYSTEM: "1",
          GIT_LFS_SKIP_SMUDGE: "1",
          GIT_OPTIONAL_LOCKS: "0",
          GIT_TERMINAL_PROMPT: "0",
          HOME: home,
          LANG: "C",
          LC_ALL: "C",
          XDG_CONFIG_HOME: home,
          ...(runOptions.disableLazyFetch === true ? { GIT_NO_LAZY_FETCH: "1" } : {}),
        },
        stdin: runOptions.stdin,
        timeoutMs: this.options.commandTimeoutMs,
        maxInputBytes: this.options.maxProcessInputBytes,
        maxOutputBytes: this.options.maxProcessOutputBytes,
        signal,
      });
    } catch (error) {
      throw sanitizeFailure(error, "unavailable");
    }
  }
}
