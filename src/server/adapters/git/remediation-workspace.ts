import { createHash } from "node:crypto";
import { constants } from "node:fs";
import {
  chmod,
  lstat,
  mkdir,
  mkdtemp,
  open,
  readFile,
  readdir,
  realpath,
  rm,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, resolve } from "node:path";
import { repositoryPathSchema } from "../../../shared/domain.js";
import type {
  ProcessRequest,
  ProcessRunnerPort,
  RemediationWorkspace,
  RemediationWorkspaceChanges,
  RemediationWorkspaceFactoryPort,
  SourceCheckout,
  SourceCheckoutFile,
} from "../../ports.js";
import { ProcessRunError } from "../../process/errors.js";
import { CodexAnalysisError, CodexCleanupError } from "../codex/errors.js";

const MAX_DIFF_BYTES = 250_000;
const COMMIT_SHA = /^[0-9a-f]{40}$/u;
const SHA256 = /^[0-9a-f]{64}$/u;
const WORKSPACE_NAME = /^oms-remediation-[A-Za-z0-9]{6}$/u;
const WORKSPACE_MARKER = ".oh-my-scan-remediation.json";
const NEUTRAL_GIT_ATTRIBUTES = "* -text -ident -filter -working-tree-encoding -eol diff\n";

interface CopiedBaseline {
  readonly includedModes: ReadonlyMap<string, SourceCheckoutFile["mode"]>;
  readonly pathsByIdentity: ReadonlyMap<string, string>;
  readonly excludedIdentities: ReadonlySet<string>;
}

export interface GitRemediationWorkspaceFactoryOptions {
  processRunner: ProcessRunnerPort;
  gitExecutable: string;
  commandTimeoutMs: number;
  maxProcessInputBytes: number;
  maxProcessOutputBytes: number;
  maxRepositoryBytes: number;
  maxRepositoryFiles: number;
  maxDiffBytes?: number;
  temporaryRoot?: string;
}

function positiveSafeInteger(value: number): boolean {
  return Number.isSafeInteger(value) && value > 0;
}

function throwIfAborted(signal: AbortSignal | undefined): void {
  if (signal?.aborted === true) throw new CodexAnalysisError("aborted");
}

function isSafeRelativePath(path: string): boolean {
  return repositoryPathSchema.safeParse(path).success
    && !path.split("/").some((part) => part.toLowerCase() === ".git");
}

function decodeText(buffer: Buffer): string | undefined {
  if (buffer.includes(0)) return undefined;
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(buffer);
  } catch {
    return undefined;
  }
}

function sha256(buffer: Buffer): string {
  return createHash("sha256").update(buffer).digest("hex");
}

function containsPrivatePath(value: string, paths: readonly string[]): boolean {
  return paths.some((path) => path.length > 0 && [
    path,
    path.replaceAll("\\", "/"),
    path.replaceAll("/", "\\"),
    path.replaceAll("/", "\\/"),
    path.replaceAll("\\", "\\\\"),
  ].some((variant) => value.includes(variant)));
}

async function validateDirectory(path: string): Promise<void> {
  const info = await lstat(path);
  if (!info.isDirectory() || info.isSymbolicLink() || await realpath(path) !== path) {
    throw new CodexAnalysisError("analysis_failed");
  }
}

async function readRegularFile(path: string, maximumBytes: number): Promise<Buffer> {
  const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const before = await handle.stat();
    if (!before.isFile() || before.nlink !== 1 || before.size > maximumBytes) {
      throw new CodexAnalysisError("analysis_failed");
    }
    const value = await handle.readFile();
    const after = await handle.stat();
    if (
      value.byteLength !== before.size
      || after.dev !== before.dev
      || after.ino !== before.ino
      || after.size !== before.size
      || after.nlink !== 1
    ) throw new CodexAnalysisError("analysis_failed");
    return value;
  } finally {
    await handle.close();
  }
}

function gitEnvironment(root: string): Readonly<Record<string, string>> {
  return {
    GCM_INTERACTIVE: "Never",
    GIT_AUTHOR_EMAIL: "baseline@invalid",
    GIT_AUTHOR_NAME: "Oh My Scan",
    GIT_ASKPASS: join(root, "disabled-askpass"),
    GIT_COMMITTER_EMAIL: "baseline@invalid",
    GIT_COMMITTER_NAME: "Oh My Scan",
    GIT_CONFIG_GLOBAL: join(root, "disabled-gitconfig"),
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_ATTR_NOSYSTEM: "1",
    GIT_LFS_SKIP_SMUDGE: "1",
    GIT_OPTIONAL_LOCKS: "0",
    GIT_TERMINAL_PROMPT: "0",
    HOME: root,
    LANG: "C",
    LC_ALL: "C",
    XDG_CONFIG_HOME: root,
  };
}

function hardenedGitArgs(args: readonly string[]): string[] {
  return [
    "-c", "core.hooksPath=/dev/null",
    "-c", "credential.helper=",
    "-c", "protocol.file.allow=never",
    "-c", "protocol.ext.allow=never",
    "-c", "http.followRedirects=false",
    "-c", "submodule.recurse=false",
    "-c", "filter.lfs.smudge=",
    "-c", "filter.lfs.required=false",
    "-c", "core.autocrlf=false",
    "-c", "core.attributesFile=/dev/null",
    ...args,
  ];
}

function workTreeArgs(gitDirectory: string, rootPath: string, args: readonly string[]): string[] {
  return [
    `--git-dir=${gitDirectory}`,
    `--work-tree=${rootPath}`,
    "-c", "core.fileMode=true",
    "-c", "core.quotePath=false",
    ...args,
  ];
}

class GitRemediationWorkspace implements RemediationWorkspace {
  private cleaned = false;

  constructor(
    readonly rootPath: string,
    private readonly root: string,
    private readonly gitDirectory: string,
    private readonly baselineCommit: string,
    private readonly baseline: CopiedBaseline,
    private readonly forbiddenPaths: readonly string[],
    private readonly removeRoot: (path: string) => Promise<void>,
    private readonly options: GitRemediationWorkspaceFactoryOptions,
    private readonly maximumDiffBytes: number,
  ) {}

  async capture(signal?: AbortSignal): Promise<RemediationWorkspaceChanges | null> {
    throwIfAborted(signal);
    if (this.cleaned) throw new CodexAnalysisError("analysis_failed");
    await this.validateWritableTree(signal);
    await this.runGit(workTreeArgs(this.gitDirectory, this.rootPath, ["add", "-A", "-f", "--", "."]), this.rootPath, undefined, signal);

    const statusResult = await this.runGit(
      workTreeArgs(this.gitDirectory, this.rootPath, ["diff", "--cached", "--name-status", "-z", "--no-renames", this.baselineCommit, "--"]),
      this.rootPath,
      undefined,
      signal,
    );
    const changes = parseNameStatus(statusResult.stdout);
    if (changes.length === 0) return null;

    const diffParts: string[] = [];
    let totalBytes = 0;
    for (const change of changes) {
      if (!isSafeRelativePath(change.path) || !["A", "M", "D"].includes(change.status)) {
        throw new CodexAnalysisError("analysis_failed");
      }
      const result = await this.runGit(
        workTreeArgs(this.gitDirectory, this.rootPath, [
          "diff", "--cached", "--binary", "--no-ext-diff", "--no-textconv", "--full-index",
          "--no-renames", "--src-prefix=a/", "--dst-prefix=b/", this.baselineCommit, "--", change.path,
        ]),
        this.rootPath,
        undefined,
        signal,
      );
      const diff = result.stdout;
      if (
        diff.length === 0
        || containsPrivatePath(diff, this.forbiddenPaths)
        || diff.includes("GIT binary patch")
        || diff.includes("Binary files ")
        || /^old mode |^new mode |^similarity index |^rename (?:from|to) /mu.test(diff)
      ) throw new CodexAnalysisError("analysis_failed");
      totalBytes += Buffer.byteLength(diff, "utf8");
      if (totalBytes > this.maximumDiffBytes) throw new CodexAnalysisError("analysis_failed");
      diffParts.push(diff.endsWith("\n") ? diff : `${diff}\n`);
    }
    return { proposedDiff: diffParts.join("") };
  }

  async cleanup(): Promise<void> {
    if (this.cleaned) return;
    try {
      await this.removeRoot(this.root);
      this.cleaned = true;
    } catch {
      throw new CodexCleanupError();
    }
  }

  private async validateWritableTree(signal: AbortSignal | undefined): Promise<void> {
    let files = 0;
    let bytes = 0;
    const seenIdentities = new Set<string>();
    const walk = async (directory: string, prefix: string): Promise<void> => {
      throwIfAborted(signal);
      const entries = await readdir(directory, { withFileTypes: true });
      entries.sort((left, right) => left.name < right.name ? -1 : left.name > right.name ? 1 : 0);
      for (const entry of entries) {
        const relative = prefix === "" ? entry.name : `${prefix}/${entry.name}`;
        if (!isSafeRelativePath(relative)) throw new CodexAnalysisError("analysis_failed");
        const identity = relative.normalize("NFC").toLowerCase();
        const baselinePath = this.baseline.pathsByIdentity.get(identity);
        if (
          seenIdentities.has(identity)
          || this.baseline.excludedIdentities.has(identity)
          || (baselinePath !== undefined && baselinePath !== relative)
        ) throw new CodexAnalysisError("analysis_failed");
        seenIdentities.add(identity);
        const path = join(directory, entry.name);
        const info = await lstat(path);
        if (info.isDirectory() && !info.isSymbolicLink()) {
          await walk(path, relative);
          continue;
        }
        if (!info.isFile() || info.isSymbolicLink() || info.nlink !== 1) {
          throw new CodexAnalysisError("analysis_failed");
        }
        const currentMode: SourceCheckoutFile["mode"] = (info.mode & 0o111) === 0 ? "100644" : "100755";
        const baselineMode = this.baseline.includedModes.get(relative);
        if (baselineMode === undefined ? currentMode !== "100644" : currentMode !== baselineMode) {
          throw new CodexAnalysisError("analysis_failed");
        }
        files += 1;
        bytes += info.size;
        if (files > this.options.maxRepositoryFiles || bytes > this.options.maxRepositoryBytes) {
          throw new CodexAnalysisError("analysis_failed");
        }
        const value = await readRegularFile(path, this.options.maxRepositoryBytes);
        if (decodeText(value) === undefined) throw new CodexAnalysisError("analysis_failed");
      }
    };
    await validateDirectory(this.rootPath);
    await walk(this.rootPath, "");
  }

  private async runGit(
    args: readonly string[],
    cwd: string,
    stdin: string | undefined,
    signal: AbortSignal | undefined,
  ): Promise<{ stdout: string }> {
    let result: Awaited<ReturnType<ProcessRunnerPort["run"]>>;
    try {
      result = await this.options.processRunner.run({
        executable: this.options.gitExecutable,
        args: hardenedGitArgs(args),
        cwd,
        environment: gitEnvironment(this.root),
        stdin,
        timeoutMs: this.options.commandTimeoutMs,
        maxInputBytes: this.options.maxProcessInputBytes,
        maxOutputBytes: this.options.maxProcessOutputBytes,
        signal,
      });
    } catch (error) {
      if (error instanceof ProcessRunError && error.code === "aborted") throw new CodexAnalysisError("aborted");
      throw new CodexAnalysisError("analysis_failed");
    }
    if (result.exitCode !== 0 || result.stderr.length > this.options.maxProcessOutputBytes) {
      throw new CodexAnalysisError("analysis_failed");
    }
    return { stdout: result.stdout };
  }
}

function parseNameStatus(value: string): { status: string; path: string }[] {
  if (value === "") return [];
  const parts = value.split("\u0000");
  if (parts.at(-1) !== "") throw new CodexAnalysisError("analysis_failed");
  parts.pop();
  const result: { status: string; path: string }[] = [];
  for (let index = 0; index < parts.length;) {
    const status = parts[index++];
    const path = parts[index++];
    if (status === undefined || path === undefined || !/^[A-Z][0-9]*$/u.test(status)) {
      throw new CodexAnalysisError("analysis_failed");
    }
    const kind = status[0] ?? "";
    result.push({ status: kind, path });
    if (kind === "R" || kind === "C") {
      const destination = parts[index++];
      if (destination === undefined) throw new CodexAnalysisError("analysis_failed");
      result.push({ status: kind, path: destination });
    }
  }
  return result;
}

export class GitRemediationWorkspaceFactory implements RemediationWorkspaceFactoryPort {
  private readonly temporaryRoot: string;
  private readonly maximumDiffBytes: number;

  constructor(private readonly options: GitRemediationWorkspaceFactoryOptions) {
    this.temporaryRoot = resolve(options.temporaryRoot ?? tmpdir());
    this.maximumDiffBytes = options.maxDiffBytes ?? MAX_DIFF_BYTES;
    if (
      typeof options.gitExecutable !== "string"
      || options.gitExecutable.length === 0
      || !isAbsolute(this.temporaryRoot)
      || !positiveSafeInteger(options.commandTimeoutMs)
      || !positiveSafeInteger(options.maxProcessInputBytes)
      || !positiveSafeInteger(options.maxProcessOutputBytes)
      || !positiveSafeInteger(options.maxRepositoryBytes)
      || !positiveSafeInteger(options.maxRepositoryFiles)
      || !positiveSafeInteger(this.maximumDiffBytes)
      || this.maximumDiffBytes > options.maxProcessOutputBytes
    ) throw new CodexAnalysisError("unavailable");
  }

  async create(checkout: SourceCheckout, signal?: AbortSignal): Promise<RemediationWorkspace> {
    throwIfAborted(signal);
    if (!COMMIT_SHA.test(checkout.commitSha) || !isAbsolute(checkout.rootPath)) {
      throw new CodexAnalysisError("analysis_failed");
    }
    let root: string | undefined;
    let markerCreated = false;
    try {
      await validateDirectory(this.temporaryRoot);
      await this.scavengeOwnedRoots();
      await validateDirectory(resolve(checkout.rootPath));
      root = await mkdtemp(join(this.temporaryRoot, "oms-remediation-"));
      await chmod(root, 0o700);
      await validateDirectory(root);
      await writeFile(
        join(root, WORKSPACE_MARKER),
        this.marker(root),
        { encoding: "utf8", flag: "wx", mode: 0o600 },
      );
      markerCreated = true;
      const workspace = join(root, "workspace");
      const control = join(root, "control.git");
      await mkdir(workspace, { mode: 0o700 });
      const baseline = await this.copyBaseline(
        resolve(checkout.rootPath),
        workspace,
        checkout.remediationFiles,
        signal,
      );
      await this.runGit(["init", "--bare", "--quiet", control], root, undefined, signal, root);
      await writeFile(join(control, "info", "attributes"), NEUTRAL_GIT_ATTRIBUTES, {
        encoding: "utf8",
        flag: "wx",
        mode: 0o600,
      });
      await this.runGit(workTreeArgs(control, workspace, ["add", "-A", "-f", "--", "."]), workspace, undefined, signal, root);
      const tree = (await this.runGit([`--git-dir=${control}`, "write-tree"], root, undefined, signal, root)).stdout.trim();
      if (!/^[0-9a-f]{40,64}$/u.test(tree)) throw new CodexAnalysisError("analysis_failed");
      const commit = (await this.runGit(
        [`--git-dir=${control}`, "commit-tree", tree],
        root,
        "baseline\n",
        signal,
        root,
      )).stdout.trim();
      if (!/^[0-9a-f]{40,64}$/u.test(commit)) throw new CodexAnalysisError("analysis_failed");
      return new GitRemediationWorkspace(
        workspace,
        root,
        control,
        commit,
        baseline,
        Object.freeze([workspace, root, control, resolve(checkout.rootPath)]),
        (path) => this.removeOwnedRoot(path),
        this.options,
        this.maximumDiffBytes,
      );
    } catch (error) {
      if (root !== undefined) {
        try {
          if (markerCreated) await this.removeOwnedRoot(root);
          else await rm(root, { recursive: true, force: true, maxRetries: 2 });
        } catch {
          throw new CodexCleanupError();
        }
      }
      if (error instanceof CodexAnalysisError) throw error;
      throw new CodexAnalysisError("analysis_failed");
    }
  }

  private marker(path: string): string {
    return JSON.stringify({ kind: "oh-my-scan-remediation", version: 1, generation: basename(path) });
  }

  private async isOwnedRoot(path: string): Promise<boolean> {
    if (dirname(path) !== this.temporaryRoot || !WORKSPACE_NAME.test(basename(path))) return false;
    try {
      await validateDirectory(path);
      const markerPath = join(path, WORKSPACE_MARKER);
      const info = await lstat(markerPath);
      return info.isFile()
        && !info.isSymbolicLink()
        && info.nlink === 1
        && info.size <= 512
        && await readFile(markerPath, "utf8") === this.marker(path);
    } catch {
      return false;
    }
  }

  private async removeOwnedRoot(path: string): Promise<void> {
    if (!await this.isOwnedRoot(path)) throw new CodexCleanupError();
    try {
      await rm(path, { recursive: true, force: true, maxRetries: 2 });
    } catch {
      throw new CodexCleanupError();
    }
  }

  private async scavengeOwnedRoots(): Promise<void> {
    const entries = await readdir(this.temporaryRoot, { withFileTypes: true });
    entries.sort((left, right) => left.name < right.name ? -1 : left.name > right.name ? 1 : 0);
    for (const entry of entries) {
      if (!entry.isDirectory() || !WORKSPACE_NAME.test(entry.name)) continue;
      const path = join(this.temporaryRoot, entry.name);
      if (await this.isOwnedRoot(path)) await this.removeOwnedRoot(path);
    }
  }

  private async copyBaseline(
    source: string,
    destination: string,
    manifest: readonly SourceCheckoutFile[] | undefined,
    signal: AbortSignal | undefined,
  ): Promise<CopiedBaseline> {
    if (manifest === undefined || manifest.length > this.options.maxRepositoryFiles) {
      throw new CodexAnalysisError("analysis_failed");
    }
    const manifestByPath = new Map<string, SourceCheckoutFile>();
    const pathsByIdentity = new Map<string, string>();
    for (const entry of manifest) {
      const identity = entry.path.normalize("NFC").toLowerCase();
      if (
        !isSafeRelativePath(entry.path)
        || (entry.mode !== "100644" && entry.mode !== "100755")
        || !Number.isSafeInteger(entry.size)
        || entry.size < 0
        || !SHA256.test(entry.sha256)
        || manifestByPath.has(entry.path)
        || pathsByIdentity.has(identity)
      ) throw new CodexAnalysisError("analysis_failed");
      manifestByPath.set(entry.path, entry);
      pathsByIdentity.set(identity, entry.path);
    }
    let files = 0;
    let bytes = 0;
    const seen = new Set<string>();
    const includedModes = new Map<string, SourceCheckoutFile["mode"]>();
    const excludedIdentities = new Set<string>();
    const walk = async (sourceDirectory: string, destinationDirectory: string, prefix: string): Promise<void> => {
      throwIfAborted(signal);
      const entries = await readdir(sourceDirectory, { withFileTypes: true });
      entries.sort((left, right) => left.name < right.name ? -1 : left.name > right.name ? 1 : 0);
      for (const entry of entries) {
        const relative = prefix === "" ? entry.name : `${prefix}/${entry.name}`;
        if (!isSafeRelativePath(relative)) throw new CodexAnalysisError("analysis_failed");
        const sourcePath = join(sourceDirectory, entry.name);
        const destinationPath = join(destinationDirectory, entry.name);
        const info = await lstat(sourcePath);
        if (info.isDirectory() && !info.isSymbolicLink()) {
          await mkdir(destinationPath, { mode: 0o700 });
          await walk(sourcePath, destinationPath, relative);
          continue;
        }
        if (!info.isFile() || info.isSymbolicLink() || info.nlink !== 1) {
          throw new CodexAnalysisError("analysis_failed");
        }
        const declared = manifestByPath.get(relative);
        if (declared === undefined || seen.has(relative)) throw new CodexAnalysisError("analysis_failed");
        seen.add(relative);
        files += 1;
        bytes += info.size;
        if (files > this.options.maxRepositoryFiles || bytes > this.options.maxRepositoryBytes) {
          throw new CodexAnalysisError("analysis_failed");
        }
        const value = await readRegularFile(sourcePath, this.options.maxRepositoryBytes);
        const text = decodeText(value) !== undefined;
        if (
          declared.size !== value.byteLength
          || declared.sha256 !== sha256(value)
          || declared.text !== text
        ) throw new CodexAnalysisError("analysis_failed");
        if (!text) {
          excludedIdentities.add(relative.normalize("NFC").toLowerCase());
          continue;
        }
        includedModes.set(relative, declared.mode);
        await writeFile(destinationPath, value, {
          flag: "wx",
          mode: declared.mode === "100755" ? 0o700 : 0o600,
        });
      }
    };
    await walk(source, destination, "");
    if (seen.size !== manifestByPath.size) throw new CodexAnalysisError("analysis_failed");
    return { includedModes, pathsByIdentity, excludedIdentities };
  }

  private async runGit(
    args: readonly string[],
    cwd: string,
    stdin: string | undefined,
    signal: AbortSignal | undefined,
    root: string,
  ): Promise<{ stdout: string }> {
    let result: Awaited<ReturnType<ProcessRunnerPort["run"]>>;
    try {
      const request: ProcessRequest = {
        executable: this.options.gitExecutable,
        args: hardenedGitArgs(args),
        cwd,
        environment: gitEnvironment(root),
        stdin,
        timeoutMs: this.options.commandTimeoutMs,
        maxInputBytes: this.options.maxProcessInputBytes,
        maxOutputBytes: this.options.maxProcessOutputBytes,
        signal,
      };
      result = await this.options.processRunner.run(request);
    } catch (error) {
      if (error instanceof ProcessRunError && error.code === "aborted") throw new CodexAnalysisError("aborted");
      throw new CodexAnalysisError("analysis_failed");
    }
    if (result.exitCode !== 0) throw new CodexAnalysisError("analysis_failed");
    return { stdout: result.stdout };
  }
}
