import { lstat, mkdtemp, readFile, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { commitShaSchema, type NormalizedFindingEvidence } from "../../../shared/domain.js";
import type {
  ProcessResult,
  ProcessRunnerPort,
  ScannerPort,
  SourceCheckout,
} from "../../ports.js";
import { ProcessRunError } from "../../process/errors.js";
import { OpenGrepScannerError, type OpenGrepScannerErrorCode } from "./errors.js";
import { verifyOpenGrepRuleset, type VerifiedOpenGrepRuleset } from "./ruleset.js";
import { parseOpenGrepSarif } from "./sarif.js";

const VERSION = /^(\d+)\.(\d+)\.(\d+)$/u;
const DEFAULT_JOBS = 1;
const DEFAULT_MAX_MEMORY_MB = 512;
const DEFAULT_RULE_TIMEOUT_SECONDS = 5;

export interface OpenGrepScannerOptions {
  processRunner: ProcessRunnerPort;
  executable: string;
  rulesDirectory?: string;
  commandTimeoutMs: number;
  maxProcessInputBytes: number;
  maxProcessOutputBytes: number;
  maxFindings: number;
  jobs?: number;
  maxMemoryMb?: number;
  ruleTimeoutSeconds?: number;
  temporaryRoot?: string;
}

interface ScannerLimits {
  jobs: number;
  maxMemoryMb: number;
  ruleTimeoutSeconds: number;
}

function positiveSafeInteger(value: number): boolean {
  return Number.isSafeInteger(value) && value > 0;
}

function compareVersions(left: string, right: string): number {
  const leftMatch = VERSION.exec(left);
  const rightMatch = VERSION.exec(right);
  if (leftMatch === null || rightMatch === null) {
    throw new OpenGrepScannerError("unsupported_version");
  }
  for (let index = 1; index <= 3; index += 1) {
    const leftPart = Number(leftMatch[index]);
    const rightPart = Number(rightMatch[index]);
    if (leftPart !== rightPart) {
      return leftPart < rightPart ? -1 : 1;
    }
  }
  return 0;
}

function isWithin(parent: string, child: string): boolean {
  const path = relative(parent, child);
  return path !== "" && path !== ".." && !path.startsWith(`..${sep}`) && !isAbsolute(path);
}

function sanitizeFailure(error: unknown, fallback: OpenGrepScannerErrorCode): OpenGrepScannerError {
  if (error instanceof OpenGrepScannerError) {
    return error;
  }
  if (error instanceof ProcessRunError) {
    if (error.code === "aborted") {
      return new OpenGrepScannerError("aborted");
    }
    if (error.code === "unavailable" || error.code === "invalid_request") {
      return new OpenGrepScannerError("unavailable");
    }
  }
  return new OpenGrepScannerError(fallback);
}

function throwIfAborted(signal: AbortSignal | undefined): void {
  if (signal?.aborted === true) {
    throw new OpenGrepScannerError("aborted");
  }
}

async function removeTemporaryDirectory(path: string): Promise<void> {
  try {
    await rm(path, { force: true, recursive: true, maxRetries: 2 });
  } catch {
    throw new OpenGrepScannerError("unavailable");
  }
}

export function defaultOpenGrepRulesDirectory(): string {
  return fileURLToPath(new URL("../../../../rules/opengrep/", import.meta.url));
}

export class OpenGrepScannerAdapter implements ScannerPort {
  private readonly rulesDirectory: string;
  private readonly temporaryRoot: string;
  private readonly limits: ScannerLimits;

  constructor(private readonly options: OpenGrepScannerOptions) {
    this.rulesDirectory = resolve(options.rulesDirectory ?? defaultOpenGrepRulesDirectory());
    this.temporaryRoot = resolve(options.temporaryRoot ?? tmpdir());
    this.limits = {
      jobs: options.jobs ?? DEFAULT_JOBS,
      maxMemoryMb: options.maxMemoryMb ?? DEFAULT_MAX_MEMORY_MB,
      ruleTimeoutSeconds: options.ruleTimeoutSeconds ?? DEFAULT_RULE_TIMEOUT_SECONDS,
    };
    if (
      !isAbsolute(this.rulesDirectory)
      || !isAbsolute(this.temporaryRoot)
      || !positiveSafeInteger(options.commandTimeoutMs)
      || !positiveSafeInteger(options.maxProcessInputBytes)
      || !positiveSafeInteger(options.maxProcessOutputBytes)
      || !positiveSafeInteger(options.maxFindings)
      || !positiveSafeInteger(this.limits.jobs)
      || !positiveSafeInteger(this.limits.maxMemoryMb)
      || !positiveSafeInteger(this.limits.ruleTimeoutSeconds)
      || this.limits.jobs > 32
    ) {
      throw new OpenGrepScannerError("unavailable");
    }
  }

  async verifyReadiness(signal?: AbortSignal): Promise<void> {
    throwIfAborted(signal);
    const ruleset = await verifyOpenGrepRuleset(this.rulesDirectory);
    await this.withTemporaryHome(async (home) => {
      await this.verifyExecutableAndRules(ruleset, home, signal);
    });
  }

  async scan(checkout: SourceCheckout, signal?: AbortSignal): Promise<readonly NormalizedFindingEvidence[]> {
    throwIfAborted(signal);
    const ruleset = await verifyOpenGrepRuleset(this.rulesDirectory);
    const checkoutRoot = await this.verifyCheckout(checkout, ruleset);
    return this.withTemporaryHome(async (home) => {
      const scannerVersion = await this.verifyExecutableAndRules(ruleset, home, signal);
      const result = await this.runScanner(
        checkoutRoot,
        home,
        this.scanArguments(ruleset),
        signal,
        "scan_failed",
      );
      if (result.exitCode !== 0) {
        throw new OpenGrepScannerError("scan_failed");
      }
      const processedSarif = await this.postprocessSarif(
        result.stdout,
        ruleset.postprocessorFile,
        home,
        signal,
      );
      return parseOpenGrepSarif(processedSarif, {
        maximumBytes: this.options.maxProcessOutputBytes,
        maximumFindings: this.options.maxFindings,
        scannerVersion,
        bundledRules: ruleset.rules,
      });
    });
  }

  private async verifyCheckout(checkout: SourceCheckout, ruleset: VerifiedOpenGrepRuleset): Promise<string> {
    try {
      if (
        typeof checkout !== "object"
        || checkout === null
        || !isAbsolute(checkout.rootPath)
        || !commitShaSchema.safeParse(checkout.commitSha).success
        || typeof checkout.cleanup !== "function"
      ) {
        throw new OpenGrepScannerError("invalid_checkout");
      }
      const root = resolve(checkout.rootPath);
      const info = await lstat(root);
      const canonical = await realpath(root);
      if (!info.isDirectory() || info.isSymbolicLink() || canonical !== root) {
        throw new OpenGrepScannerError("invalid_checkout");
      }
      const protectedPaths = [...ruleset.ruleFiles, ...ruleset.testFiles, ruleset.ignoreFile];
      if (protectedPaths.some((path) => path === root || isWithin(root, path))) {
        throw new OpenGrepScannerError("invalid_checkout");
      }
      return root;
    } catch (error) {
      throw sanitizeFailure(error, "invalid_checkout");
    }
  }

  private async verifyExecutableAndRules(
    ruleset: VerifiedOpenGrepRuleset,
    home: string,
    signal?: AbortSignal,
  ): Promise<string> {
    const versionResult = await this.runScanner(
      ruleset.directory,
      home,
      ["--version"],
      signal,
      "unavailable",
    );
    const version = versionResult.stdout.endsWith("\n")
      ? versionResult.stdout.slice(0, -1)
      : versionResult.stdout;
    if (
      versionResult.exitCode !== 0
      || versionResult.stderr !== ""
      || !VERSION.test(version)
      || compareVersions(version, ruleset.minimumVersion) < 0
      || compareVersions(version, ruleset.maximumExclusiveVersion) >= 0
    ) {
      throw new OpenGrepScannerError("unsupported_version");
    }

    const testArguments = ["test", "--strict"];
    for (const ruleFile of ruleset.ruleFiles) {
      testArguments.push("--config", ruleFile);
    }
    testArguments.push(...ruleset.testFiles);
    const testResult = await this.runScanner(
      ruleset.directory,
      home,
      testArguments,
      signal,
      "ruleset_test_failed",
    );
    if (testResult.exitCode !== 0) {
      throw new OpenGrepScannerError("ruleset_test_failed");
    }
    return version;
  }

  private scanArguments(ruleset: VerifiedOpenGrepRuleset): string[] {
    const arguments_ = [
      "scan",
      "--no-rewrite-rule-ids",
      "--sarif",
      "--dataflow-traces",
      "--no-git-ignore",
      "--semgrepignore-filename", ruleset.ignoreFile,
      "--disable-nosem",
      "--no-autofix",
      "--no-progress-bar",
      "--strict",
      "--jobs", String(this.limits.jobs),
      "--timeout", String(this.limits.ruleTimeoutSeconds),
      "--max-memory", String(this.limits.maxMemoryMb),
      // Git has already accepted and bounded the whole fixed tree. A positive
      // value would silently omit an accepted large source file, so disable
      // OpenGrep's per-target skip filter and fail the scan on any later limit.
      "--max-target-bytes", "0",
      "--max-match-per-file", String(this.options.maxFindings),
      "--project-root", ".",
    ];
    for (const ruleFile of ruleset.ruleFiles) {
      arguments_.push("--config", ruleFile);
    }
    arguments_.push(".");
    return arguments_;
  }

  private async runScanner(
    cwd: string,
    home: string,
    args: readonly string[],
    signal: AbortSignal | undefined,
    failureCode: OpenGrepScannerErrorCode,
  ): Promise<ProcessResult> {
    throwIfAborted(signal);
    try {
      return await this.options.processRunner.run({
        executable: this.options.executable,
        args,
        cwd,
        environment: {
          HOME: home,
          LANG: "C",
          LC_ALL: "C",
          OPENGREP_RULES: "",
          SEMGREP_RULES: "",
          TMPDIR: home,
        },
        timeoutMs: this.options.commandTimeoutMs,
        maxInputBytes: this.options.maxProcessInputBytes,
        maxOutputBytes: this.options.maxProcessOutputBytes,
        signal,
      });
    } catch (error) {
      throw sanitizeFailure(error, failureCode);
    }
  }

  private async postprocessSarif(
    rawSarif: string,
    postprocessorPath: string,
    home: string,
    signal: AbortSignal | undefined,
  ): Promise<string> {
    throwIfAborted(signal);
    const inputPath = join(home, "native.sarif");
    const outputPath = join(home, "normalized.sarif");
    try {
      if (Buffer.byteLength(rawSarif, "utf8") > this.options.maxProcessOutputBytes) {
        throw new OpenGrepScannerError("scan_failed");
      }
      await writeFile(inputPath, rawSarif, { encoding: "utf8", flag: "wx", mode: 0o600 });
      const result = await this.options.processRunner.run({
        executable: process.execPath,
        args: [postprocessorPath, inputPath, outputPath],
        cwd: home,
        environment: {
          HOME: home,
          LANG: "C",
          LC_ALL: "C",
          TMPDIR: home,
        },
        timeoutMs: this.options.commandTimeoutMs,
        maxInputBytes: this.options.maxProcessInputBytes,
        maxOutputBytes: this.options.maxProcessOutputBytes,
        signal,
      });
      if (result.exitCode !== 0 || result.stdout !== "" || result.stderr !== "") {
        throw new OpenGrepScannerError("scan_failed");
      }
      const info = await lstat(outputPath);
      if (
        !info.isFile()
        || info.isSymbolicLink()
        || info.size > this.options.maxProcessOutputBytes
        || await realpath(outputPath) !== outputPath
      ) {
        throw new OpenGrepScannerError("scan_failed");
      }
      const output = await readFile(outputPath, "utf8");
      if (Buffer.byteLength(output, "utf8") > this.options.maxProcessOutputBytes) {
        throw new OpenGrepScannerError("scan_failed");
      }
      return output;
    } catch (error) {
      throw sanitizeFailure(error, "scan_failed");
    }
  }

  private async withTemporaryHome<T>(operation: (home: string) => Promise<T>): Promise<T> {
    let home: string;
    try {
      home = await mkdtemp(join(this.temporaryRoot, "oms-opengrep-"));
    } catch {
      throw new OpenGrepScannerError("unavailable");
    }
    let result: T | undefined;
    let failure: unknown;
    try {
      result = await operation(home);
    } catch (error) {
      failure = error;
    }
    let cleanupFailure: unknown;
    try {
      await removeTemporaryDirectory(home);
    } catch (error) {
      cleanupFailure = error;
    }
    if (failure !== undefined) {
      throw sanitizeFailure(failure, "unavailable");
    }
    if (cleanupFailure !== undefined) {
      throw sanitizeFailure(cleanupFailure, "unavailable");
    }
    return result as T;
  }
}
