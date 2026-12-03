import { createHash } from "node:crypto";
import { constants } from "node:fs";
import { access, cp, mkdir, mkdtemp, readFile, readdir, rm, symlink, writeFile } from "node:fs/promises";
import { homedir, tmpdir } from "node:os";
import { delimiter, dirname, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import type { ProcessRequest, ProcessResult, ProcessRunnerPort, SourceCheckout } from "../../ports.js";
import { ProcessRunError } from "../../process/errors.js";
import { NodeProcessRunner } from "../../process/process-runner.js";
import { OpenGrepScannerError } from "./errors.js";
import {
  defaultOpenGrepRulesDirectory,
  OpenGrepScannerAdapter,
  type OpenGrepScannerOptions,
} from "./opengrep-scanner-adapter.js";
import { verifyOpenGrepRuleset, type BundledRuleContract } from "./ruleset.js";
import { parseOpenGrepSarif } from "./sarif.js";

const fakeOpenGrep = resolve(tmpdir(), "oms-fake-opengrep");
const fixtureRoot = resolve(dirname(fileURLToPath(import.meta.url)), "fixtures");
const sourceRules = defaultOpenGrepRulesDirectory();
const temporaryDirectories: string[] = [];
const commitSha = "0123456789abcdef0123456789abcdef01234567";
const evalFingerprint = "1".repeat(128);
const taintFingerprint = "e".repeat(128);
const nativeFingerprint = (base: string, index = 0) => `${base}_${String(index)}`;

const ruleContracts = new Map<string, BundledRuleContract>([
  ["oms.javascript.security.dynamic-eval", {
    id: "oms.javascript.security.dynamic-eval",
    cwe: "CWE-95",
    title: "Dynamic JavaScript evaluation",
    description: "Dynamic code evaluation can execute attacker-controlled JavaScript.",
  }],
  ["oms.javascript.security.untrusted-command-exec", {
    id: "oms.javascript.security.untrusted-command-exec",
    cwe: "CWE-78",
    title: "Untrusted data in shell command",
    description: "HTTP request data reaches a shell command execution sink.",
  }],
]);

function descriptor(contract: BundledRuleContract) {
  return {
    id: contract.id,
    name: contract.id,
    shortDescription: { text: contract.title },
    fullDescription: { text: contract.description },
    properties: { precision: "very-high", tags: [contract.cwe, "security"] },
  };
}

function location(file = "findings.js", line = 2) {
  return {
    physicalLocation: {
      artifactLocation: { uri: file, uriBaseId: "%SRCROOT%" },
      region: { startLine: line, startColumn: 3, endLine: line, endColumn: 17 },
    },
  };
}

function evalResult(fingerprint = evalFingerprint) {
  const contract = ruleContracts.get("oms.javascript.security.dynamic-eval");
  if (contract === undefined) {
    throw new Error("missing test rule");
  }
  return {
    ruleId: contract.id,
    message: { text: contract.description },
    fingerprints: { "matchBasedId/v1": fingerprint },
    locations: [location()],
    properties: { ignoredNoise: true },
  };
}

function taintResult(fingerprint = taintFingerprint) {
  const contract = ruleContracts.get("oms.javascript.security.untrusted-command-exec");
  if (contract === undefined) {
    throw new Error("missing test rule");
  }
  const source = location("findings.js", 6);
  const propagation = location("findings.js", 6);
  const sink = location("findings.js", 7);
  return {
    ruleId: contract.id,
    ruleIndex: 1,
    message: { text: contract.description },
    fingerprints: { "matchBasedId/v1": fingerprint },
    locations: [sink],
    codeFlows: [{
      message: { text: "scan-global path-bearing noise" },
      threadFlows: [{
        locations: [source, propagation, sink].map((entry, index) => ({
          location: { ...entry, message: { text: `hostile explanation ${index}` } },
          nestingLevel: 0,
        })),
      }],
    }],
  };
}

function sarif(results: unknown[] = [evalResult()]) {
  return {
    version: "2.1.0",
    $schema: "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json",
    runs: [{
      invocations: [{ executionSuccessful: true, toolExecutionNotifications: [], machine: "noise" }],
      tool: {
        driver: {
          name: "Opengrep",
          semanticVersion: "2.1.0",
          rules: [...ruleContracts.values()].map(descriptor),
          organization: "unstable-noise",
        },
      },
      results,
      automationDetails: { id: "unstable-run-id" },
    }],
  };
}

function sarifText(results: unknown[] = [evalResult(nativeFingerprint(evalFingerprint))]): string {
  return `${JSON.stringify(sarif(results))}\n`;
}

type RunnerOutcome = ProcessResult | Error | ((request: ProcessRequest) => Promise<ProcessResult>);

class FakeRunner implements ProcessRunnerPort {
  readonly requests: ProcessRequest[] = [];

  constructor(private readonly outcomes: RunnerOutcome[]) {}

  async run(request: ProcessRequest): Promise<ProcessResult> {
    this.requests.push(request);
    const outcome = this.outcomes.shift();
    if (outcome === undefined) {
      return Promise.reject(new Error("unexpected process call"));
    }
    if (outcome instanceof Error) throw outcome;
    return typeof outcome === "function" ? outcome(request) : outcome;
  }
}

const success = (stdout = "", stderr = ""): ProcessResult => ({ exitCode: 0, stdout, stderr });
const runActualProcess = (request: ProcessRequest) => new NodeProcessRunner().run(request);

function checkout(rootPath = fixtureRoot): SourceCheckout {
  return { rootPath, commitSha, cleanup: async () => undefined };
}

function adapterOptions(processRunner: ProcessRunnerPort, overrides: Partial<OpenGrepScannerOptions> = {}): OpenGrepScannerOptions {
  return {
    processRunner,
    executable: fakeOpenGrep,
    rulesDirectory: sourceRules,
    commandTimeoutMs: 30_000,
    maxProcessInputBytes: 1_000_000,
    maxProcessOutputBytes: 1_000_000,
    maxFindings: 10_000,
    jobs: 1,
    maxMemoryMb: 512,
    ruleTimeoutSeconds: 5,
    ...overrides,
  };
}

async function makeTemporaryDirectory(prefix: string): Promise<string> {
  const path = await mkdtemp(join(tmpdir(), prefix));
  temporaryDirectories.push(path);
  return path;
}

async function copyRules(): Promise<string> {
  const root = await makeTemporaryDirectory("oms-opengrep-rules-");
  const destination = join(root, "opengrep");
  await cp(sourceRules, destination, { recursive: true });
  return destination;
}

function sha256(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

async function requireInstalledOpenGrep(): Promise<string> {
  const override = process.env.OPENGREP_TEST_EXECUTABLE;
  const defaultName = process.platform === "win32" ? "opengrep.exe" : "opengrep";
  const requestedName = override ?? defaultName;
  const pathCandidates = (process.env.PATH ?? "")
    .split(delimiter)
    .filter((entry) => entry !== "")
    .map((entry) => resolve(entry, requestedName));
  const candidates = override === undefined
    ? [join(homedir(), ".opengrep", "cli", "latest", defaultName), ...pathCandidates]
    : isAbsolute(override) || override.includes("/") || override.includes("\\")
      ? [resolve(override)]
      : pathCandidates;
  for (const candidate of candidates) {
    try {
      await access(candidate, constants.X_OK);
      return resolve(candidate);
    } catch {
      // Continue through explicit portable discovery candidates.
    }
  }
  const discovery = override === undefined
    ? "OPENGREP_TEST_EXECUTABLE, ~/.opengrep/cli/latest/opengrep, or PATH"
    : `OPENGREP_TEST_EXECUTABLE=${JSON.stringify(override)}`;
  throw new Error(`Required real OpenGrep test executable was not found via ${discovery}.`);
}

async function rewriteRuleFile(
  rulesRoot: string,
  mutate: (value: { rules: Record<string, unknown>[] }) => void,
): Promise<void> {
  const rulePath = join(rulesRoot, "config/javascript-security.yaml");
  const ruleFile = JSON.parse(await readFile(rulePath, "utf8")) as { rules: Record<string, unknown>[] };
  mutate(ruleFile);
  const serialized = `${JSON.stringify(ruleFile, null, 2)}\n`;
  await writeFile(rulePath, serialized);
  const manifestPath = join(rulesRoot, "manifest.json");
  const manifest = JSON.parse(await readFile(manifestPath, "utf8")) as {
    ruleFiles: { path: string; sha256: string }[];
  };
  const entry = manifest.ruleFiles.find(({ path }) => path === "config/javascript-security.yaml");
  if (entry === undefined) {
    throw new Error("missing test manifest entry");
  }
  entry.sha256 = sha256(serialized);
  await writeFile(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`);
}

afterEach(async () => {
  await Promise.all(temporaryDirectories.splice(0).map((path) => rm(path, { force: true, recursive: true })));
});

describe("bundled OpenGrep ruleset", () => {
  it("verifies the exact manifest, coverage, hashes, rule metadata, ignore file, and tests", async () => {
    const ruleset = await verifyOpenGrepRuleset(sourceRules);
    expect(ruleset.rulesetVersion).toBe("1.0.0");
    expect([...ruleset.rules.values()]).toEqual([...ruleContracts.values()]);
    expect(ruleset.ruleFiles).toHaveLength(1);
    expect(ruleset.testFiles).toHaveLength(1);
    expect(ruleset.postprocessorFile).toBe(join(sourceRules, "postprocess-opengrep-sarif.mjs"));
  });

  it.each([
    ["tampered rule", async (root: string) => writeFile(join(root, "config/javascript-security.yaml"), "{}\n")],
    ["tampered postprocessor", async (root: string) => writeFile(join(root, "postprocess-opengrep-sarif.mjs"), "throw new Error();\n")],
    ["tampered ignore file", async (root: string) => writeFile(join(root, "scan.ignore"), "dist/\n")],
    ["missing rule", async (root: string) => rm(join(root, "config/javascript-security.yaml"))],
    ["extra rule", async (root: string) => writeFile(join(root, "config/extra.yaml"), "{\"rules\":[]}")],
    ["symlinked rule", async (root: string) => {
      const path = join(root, "config/javascript-security.yaml");
      await rm(path);
      await symlink(join(sourceRules, "config/javascript-security.yaml"), path);
    }],
    ["symlinked postprocessor", async (root: string) => {
      const path = join(root, "postprocess-opengrep-sarif.mjs");
      await rm(path);
      await symlink(join(sourceRules, "postprocess-opengrep-sarif.mjs"), path);
    }],
  ])("rejects %s", async (_name, tamper) => {
    const root = await copyRules();
    await tamper(root);
    await expect(verifyOpenGrepRuleset(root)).rejects.toMatchObject({ code: "invalid_ruleset" });
  });

  it.each([
    ["duplicate stable IDs", (value: { rules: Record<string, unknown>[] }) => {
      value.rules[1] = { ...value.rules[1], id: value.rules[0]?.id };
    }],
    ["missing CWE", (value: { rules: Record<string, unknown>[] }) => {
      value.rules[0] = { ...value.rules[0], metadata: { cwe: [], shortDescription: "title" } };
    }],
    ["multiple CWEs", (value: { rules: Record<string, unknown>[] }) => {
      value.rules[0] = { ...value.rules[0], metadata: { cwe: ["CWE-95", "CWE-79"], shortDescription: "title" } };
    }],
    ["empty shortDescription", (value: { rules: Record<string, unknown>[] }) => {
      value.rules[0] = { ...value.rules[0], metadata: { cwe: ["CWE-95"], shortDescription: "" } };
    }],
    ["empty message", (value: { rules: Record<string, unknown>[] }) => {
      value.rules[0] = { ...value.rules[0], message: "" };
    }],
  ])("rejects manifest-consistent rule files with %s", async (_name, mutate) => {
    const root = await copyRules();
    await rewriteRuleFile(root, mutate);
    await expect(verifyOpenGrepRuleset(root)).rejects.toMatchObject({ code: "invalid_ruleset" });
  });
});

describe("OpenGrep SARIF boundary", () => {
  const parse = (value: unknown, overrides: Partial<Parameters<typeof parseOpenGrepSarif>[1]> = {}) =>
    parseOpenGrepSarif(JSON.stringify(value), {
      maximumBytes: 1_000_000,
      maximumFindings: 100,
      scannerVersion: "2.1.0",
      bundledRules: ruleContracts,
      ...overrides,
    });

  it("normalizes no-trace and traced findings, strips noise, and sorts by fingerprint then hash", () => {
    const first = "a".repeat(128);
    const last = "f".repeat(128);
    const findings = parse(sarif([taintResult(last), evalResult(first)]));
    expect(findings.map(({ fingerprint }) => fingerprint)).toEqual([first, last]);
    expect(findings[0]?.trace).toBeUndefined();
    expect(findings[1]?.trace?.map(({ kind, location }) => [kind, location.file, location.line])).toEqual([
      ["source", "findings.js", 6],
      ["propagation", "findings.js", 6],
      ["sink", "findings.js", 7],
    ]);
    const serialized = JSON.stringify(findings);
    expect(serialized).not.toContain("automationDetails");
    expect(serialized).not.toContain("invocations");
    expect(serialized).not.toContain("semanticVersion");
    expect(serialized).not.toContain("hostile explanation");
    expect(serialized).not.toContain("ignoredNoise");
    expect(findings.map(({ sarifHash }) => sarifHash)).toEqual([
      "04e39294fb3472abeb5dda85ed8b531c4f48a48814e629caf0574b50af7b2e8e",
      "a6d0bc75580d382e84f082a4b0aaeba231dd818cf94877aad7959a07e330b547",
    ]);
  });

  it("accepts exactly zero findings with the complete bundled descriptor set", () => {
    expect(parse(sarif([]))).toEqual([]);
  });

  it.each([
    ["not JSON", "not json"],
    ["trailing prose", `${JSON.stringify(sarif())} prose`],
    ["wrong SARIF version", { ...sarif(), version: "2.0.0" }],
    ["multiple runs", { ...sarif(), runs: [...sarif().runs, ...sarif().runs] }],
    ["failed invocation", (() => {
      const value = sarif(); value.runs[0]!.invocations[0]!.executionSuccessful = false; return value;
    })()],
    ["scanner notification", (() => {
      const value = sarif();
      (value.runs[0]!.invocations[0]! as { toolExecutionNotifications: unknown[] }).toolExecutionNotifications = [{}];
      return value;
    })()],
    ["wrong tool", (() => {
      const value = sarif(); value.runs[0]!.tool.driver.name = "Other"; return value;
    })()],
    ["wrong scanner protocol version", sarif()],
  ])("rejects malformed document protocol: %s", (_name, value) => {
    const options = _name === "wrong scanner protocol version" ? { scannerVersion: "2.2.0" } : {};
    expect(() => typeof value === "string"
      ? parseOpenGrepSarif(value, {
        maximumBytes: 1_000_000,
        maximumFindings: 100,
        scannerVersion: "2.1.0",
        bundledRules: ruleContracts,
      })
      : parse(value, options)).toThrowError(OpenGrepScannerError);
  });

  it.each([
    ["missing fingerprint key", (result: Record<string, unknown>) => { result.fingerprints = { other: "x" }; }],
    ["empty fingerprint", (result: Record<string, unknown>) => { result.fingerprints = { "matchBasedId/v1": "" }; }],
    ["whitespace fingerprint", (result: Record<string, unknown>) => { result.fingerprints = { "matchBasedId/v1": " x" }; }],
    ["native suffix not postprocessed", (result: Record<string, unknown>) => {
      result.fingerprints = { "matchBasedId/v1": nativeFingerprint(evalFingerprint) };
    }],
    ["short fingerprint", (result: Record<string, unknown>) => { result.fingerprints = { "matchBasedId/v1": "a".repeat(127) }; }],
    ["uppercase fingerprint", (result: Record<string, unknown>) => { result.fingerprints = { "matchBasedId/v1": "A".repeat(128) }; }],
    ["unknown rule ID", (result: Record<string, unknown>) => { result.ruleId = "unknown.rule"; }],
    ["wrong rule index", (result: Record<string, unknown>) => { result.ruleIndex = 1; }],
    ["conflicting result message", (result: Record<string, unknown>) => { result.message = { text: "different" }; }],
    ["missing locations", (result: Record<string, unknown>) => { result.locations = []; }],
  ])("rejects result contract violation: %s", (_name, mutate) => {
    const result = evalResult() as Record<string, unknown>;
    mutate(result);
    expect(() => parse(sarif([result]))).toThrowError(OpenGrepScannerError);
  });

  it.each([
    ["absolute URI", "/tmp/secret.js"],
    ["URI scheme", "file:///tmp/secret.js"],
    ["percent-encoded path", "src/%2e%2e/secret.js"],
    ["path escape", "../secret.js"],
    ["backslash", "src\\secret.js"],
    ["query", "src/file.js?secret"],
    ["fragment", "src/file.js#secret"],
  ])("rejects unsafe primary location: %s", (_name, uri) => {
    const result = evalResult();
    result.locations[0]!.physicalLocation.artifactLocation.uri = uri;
    expect(() => parse(sarif([result]))).toThrowError(OpenGrepScannerError);
  });

  it.each([
    ["zero line", { startLine: 0, startColumn: 1 }],
    ["zero column", { startLine: 1, startColumn: 0 }],
    ["end before start", { startLine: 3, endLine: 2 }],
    ["end column without end line", { startLine: 1, endColumn: 4 }],
    ["end column before start", { startLine: 1, startColumn: 5, endLine: 1, endColumn: 4 }],
  ])("rejects out-of-contract primary regions: %s", (_name, region) => {
    const result = evalResult();
    (result.locations[0]!.physicalLocation as { region: unknown }).region = region;
    expect(() => parse(sarif([result]))).toThrowError(OpenGrepScannerError);
  });

  it("rejects any unsafe trace location instead of dropping it", () => {
    const result = taintResult();
    result.codeFlows[0]!.threadFlows[0]!.locations[1]!.location.physicalLocation.artifactLocation.uri = "../escape.js";
    expect(() => parse(sarif([result]))).toThrowError(OpenGrepScannerError);
  });

  it("rejects missing, duplicate, ambiguous, or conflicting rule descriptors", () => {
    for (const mutate of [
      (rules: ReturnType<typeof descriptor>[]) => rules.pop(),
      (rules: ReturnType<typeof descriptor>[]) => rules.push({ ...rules[0]! }),
      (rules: ReturnType<typeof descriptor>[]) => { rules[0]!.properties.tags = ["CWE-95", "CWE-79"]; },
      (rules: ReturnType<typeof descriptor>[]) => { rules[0]!.shortDescription.text = "different"; },
      (rules: ReturnType<typeof descriptor>[]) => { rules[0]!.fullDescription.text = "different"; },
    ]) {
      const value = sarif();
      mutate(value.runs[0]!.tool.driver.rules);
      expect(() => parse(value)).toThrowError(OpenGrepScannerError);
    }
  });

  it("rejects conflicting metadata across results with the same fingerprint", () => {
    expect(() => parse(sarif([evalResult(evalFingerprint), taintResult(evalFingerprint)])))
      .toThrowError(OpenGrepScannerError);
  });

  it("groups multiple postprocessed results under one issue fingerprint with distinct ordered finding hashes", () => {
    const results = [2, 3, 4].map((line) => {
      const result = evalResult(evalFingerprint);
      result.locations = [location("duplicates.js", line)];
      return result;
    });
    const findings = parse(sarif(results));
    expect(findings.map(({ fingerprint }) => fingerprint)).toEqual([
      evalFingerprint,
      evalFingerprint,
      evalFingerprint,
    ]);
    expect(new Set(findings.map(({ sarifHash }) => sarifHash)).size).toBe(3);
    expect(findings.map(({ sarifHash }) => sarifHash)).toEqual(
      findings.map(({ sarifHash }) => sarifHash).sort(),
    );
    expect(findings.map(({ sarif }) => (
      sarif.runs as { results: { fingerprints: Record<string, string> }[] }[]
    )[0]?.results[0]?.fingerprints["matchBasedId/v1"])).toEqual([
      evalFingerprint,
      evalFingerprint,
      evalFingerprint,
    ]);
  });

  it("enforces whole-output and result-count bounds before returning anything", () => {
    expect(() => parse(sarif(), { maximumBytes: 10 })).toThrowError(OpenGrepScannerError);
    expect(() => parse(sarif([evalResult(evalFingerprint), evalResult(taintFingerprint)]), { maximumFindings: 1 }))
      .toThrowError(OpenGrepScannerError);
  });
});

describe("OpenGrep process boundary", () => {
  it("uses locked readiness and scan argv, isolated environment, and only app-owned config", async () => {
    const runner = new FakeRunner([success("2.1.0\n"), success(), success(sarifText()), runActualProcess]);
    const adapter = new OpenGrepScannerAdapter(adapterOptions(runner));
    const findings = await adapter.scan(checkout());
    expect(findings).toHaveLength(1);
    expect(findings[0]?.fingerprint).toBe(evalFingerprint);
    expect(runner.requests).toHaveLength(4);

    const [versionRequest, testRequest, scanRequest, postprocessRequest] = runner.requests;
    expect(versionRequest?.args).toEqual(["--version"]);
    expect(testRequest?.args).toEqual([
      "test", "--strict",
      "--config", join(sourceRules, "config/javascript-security.yaml"),
      join(sourceRules, "tests/javascript-security.js"),
    ]);
    expect(scanRequest?.args).toEqual([
      "scan",
      "--no-rewrite-rule-ids",
      "--sarif",
      "--dataflow-traces",
      "--no-git-ignore",
      "--semgrepignore-filename", join(sourceRules, "scan.ignore"),
      "--disable-nosem",
      "--no-autofix",
      "--no-progress-bar",
      "--strict",
      "--jobs", "1",
      "--timeout", "5",
      "--max-memory", "512",
      "--max-target-bytes", "0",
      "--max-match-per-file", "10000",
      "--project-root", ".",
      "--config", join(sourceRules, "config/javascript-security.yaml"),
      ".",
    ]);
    expect(scanRequest?.cwd).toBe(fixtureRoot);
    for (const request of [versionRequest, testRequest, scanRequest]) {
      expect(request).toBeDefined();
      if (request === undefined) throw new Error("missing scanner request");
      expect(request.executable).toBe(fakeOpenGrep);
      expect(request.stdin).toBeUndefined();
      expect(request.environment).toEqual({
        HOME: request.environment.HOME,
        LANG: "C",
        LC_ALL: "C",
        OPENGREP_RULES: "",
        SEMGREP_RULES: "",
        TMPDIR: request.environment.HOME,
      });
      expect(Object.keys(request.environment).some((key) => /TOKEN|KEY|PROXY|TRACE|METRIC/u.test(key))).toBe(false);
      expect(request.args).not.toContain("--autofix");
      expect(request.args.some((argument) => argument === "auto" || /^(?:https?:|git\+|registry:)/u.test(argument))).toBe(false);
      expect(request.args.some((argument) => argument.endsWith("/.semgrep.yml"))).toBe(false);
    }
    expect(postprocessRequest).toMatchObject({
      executable: process.execPath,
      args: [
        join(sourceRules, "postprocess-opengrep-sarif.mjs"),
        expect.stringMatching(/\/oms-opengrep-[^/]+\/native\.sarif$/u),
        expect.stringMatching(/\/oms-opengrep-[^/]+\/normalized\.sarif$/u),
      ],
      cwd: expect.stringMatching(/\/oms-opengrep-[^/]+$/u),
      environment: {
        HOME: expect.stringMatching(/\/oms-opengrep-[^/]+$/u),
        LANG: "C",
        LC_ALL: "C",
        TMPDIR: expect.stringMatching(/\/oms-opengrep-[^/]+$/u),
      },
      timeoutMs: 30_000,
      maxInputBytes: 1_000_000,
      maxOutputBytes: 1_000_000,
    });
    expect(postprocessRequest?.environment).not.toHaveProperty("OPENGREP_RULES");
  });

  it.each([
    ["start failure", new ProcessRunError("unavailable"), "unavailable"],
    ["timeout", new ProcessRunError("timed_out"), "scan_failed"],
    ["nonzero", { exitCode: 2, stdout: "", stderr: "redacted" }, "scan_failed"],
  ])("fails closed on postprocessor %s", async (_name, outcome, code) => {
    const runner = new FakeRunner([success("2.1.0\n"), success(), success(sarifText()), outcome]);
    await expect(new OpenGrepScannerAdapter(adapterOptions(runner)).scan(checkout()))
      .rejects.toMatchObject({ code });
  });

  it("postprocesses three native indexes into one issue with three canonical findings", async () => {
    const results = [0, 1, 2].map((index) => {
      const result = evalResult(nativeFingerprint(evalFingerprint, index));
      result.locations = [location("duplicates.js", index + 2)];
      return result;
    });
    const runner = new FakeRunner([
      success("2.1.0\n"),
      success(),
      success(sarifText(results)),
      runActualProcess,
    ]);
    const findings = await new OpenGrepScannerAdapter(adapterOptions(runner)).scan(checkout());
    expect(findings).toHaveLength(3);
    expect(new Set(findings.map(({ fingerprint }) => fingerprint))).toEqual(new Set([evalFingerprint]));
    expect(new Set(findings.map(({ sarifHash }) => sarifHash)).size).toBe(3);
    expect(findings.every(({ sarif }) => JSON.stringify(sarif).includes(evalFingerprint))).toBe(true);
    expect(findings.some(({ sarif }) => JSON.stringify(sarif).includes(`${evalFingerprint}_`))).toBe(false);
  });

  it("fails closed on missing or malformed postprocessor output and removes its temporary home", async () => {
    const temporaryRoot = await makeTemporaryDirectory("oms-opengrep-postprocess-");
    const missing = new FakeRunner([success("2.1.0\n"), success(), success(sarifText()), success()]);
    await expect(new OpenGrepScannerAdapter(adapterOptions(missing, { temporaryRoot })).scan(checkout()))
      .rejects.toMatchObject({ code: "scan_failed" });
    expect(await readdir(temporaryRoot)).toEqual([]);

    const malformed = new FakeRunner([
      success("2.1.0\n"),
      success(),
      success(sarifText()),
      async (request) => {
        const outputPath = request.args[2];
        if (outputPath === undefined) throw new Error("missing output path");
        await writeFile(outputPath, "not json\n", { flag: "wx", mode: 0o600 });
        return success();
      },
    ]);
    await expect(new OpenGrepScannerAdapter(adapterOptions(malformed, { temporaryRoot })).scan(checkout()))
      .rejects.toMatchObject({ code: "invalid_sarif" });
    expect(await readdir(temporaryRoot)).toEqual([]);
  });

  it("supports explicit readiness without a checkout", async () => {
    const runner = new FakeRunner([success("2.1.0\n"), success()]);
    await new OpenGrepScannerAdapter(adapterOptions(runner)).verifyReadiness();
    expect(runner.requests.map(({ args }) => args[0])).toEqual(["--version", "test"]);
  });

  it.each([
    ["too old", "2.0.9\n"],
    ["next major", "3.0.0\n"],
    ["malformed", "v2.1.0\n"],
    ["extra output", "2.1.0\nextra\n"],
  ])("rejects %s scanner versions", async (_name, stdout) => {
    const runner = new FakeRunner([success(stdout)]);
    await expect(new OpenGrepScannerAdapter(adapterOptions(runner)).verifyReadiness())
      .rejects.toMatchObject({ code: "unsupported_version" });
  });

  it("rejects version stderr, rule-test nonzero, and scan nonzero", async () => {
    await expect(new OpenGrepScannerAdapter(adapterOptions(new FakeRunner([success("2.1.0\n", "noise")]))).verifyReadiness())
      .rejects.toMatchObject({ code: "unsupported_version" });
    await expect(new OpenGrepScannerAdapter(adapterOptions(new FakeRunner([
      success("2.1.0\n"), { exitCode: 2, stdout: "", stderr: "secret path" },
    ]))).verifyReadiness()).rejects.toMatchObject({ code: "ruleset_test_failed" });
    await expect(new OpenGrepScannerAdapter(adapterOptions(new FakeRunner([
      success("2.1.0\n"), success(), { exitCode: 2, stdout: "", stderr: "secret path" },
    ]))).scan(checkout())).rejects.toMatchObject({ code: "scan_failed" });
  });

  it.each([
    ["abort", new ProcessRunError("aborted"), "aborted"],
    ["start failure", new ProcessRunError("unavailable"), "unavailable"],
    ["timeout", new ProcessRunError("timed_out"), "unavailable"],
    ["output overflow", new ProcessRunError("output_limit"), "unavailable"],
  ])("sanitizes readiness %s", async (_name, error, code) => {
    await expect(new OpenGrepScannerAdapter(adapterOptions(new FakeRunner([error]))).verifyReadiness())
      .rejects.toMatchObject({ code });
  });

  it("maps malformed native scan protocol to a context-free postprocess failure", async () => {
    const secret = "/private/checkout/credential-token";
    const runner = new FakeRunner([success("2.1.0\n"), success(), success(`${secret} not json`)]);
    const error = await new OpenGrepScannerAdapter(adapterOptions(runner)).scan(checkout()).catch((caught: unknown) => caught);
    expect(error).toMatchObject({ code: "scan_failed" });
    expect(String(error)).not.toContain(secret);
    expect((error as Error).stack).not.toContain(secret);
  });

  it("rejects malformed, symlinked, and rules-containing checkouts before scanning", async () => {
    const runner = new FakeRunner([]);
    const adapter = new OpenGrepScannerAdapter(adapterOptions(runner));
    await expect(adapter.scan({ ...checkout(), commitSha: "bad" })).rejects.toMatchObject({ code: "invalid_checkout" });
    await expect(adapter.scan(checkout(sourceRules))).rejects.toMatchObject({ code: "invalid_checkout" });
    expect(runner.requests).toEqual([]);
  });
});

describe("real OpenGrep acceptance", () => {
  it("passes app-owned rule tests and returns zero, no-trace, and traced controlled findings", async () => {
    const executable = await requireInstalledOpenGrep();
    const adapter = new OpenGrepScannerAdapter(adapterOptions(new NodeProcessRunner(), { executable }));
    await adapter.verifyReadiness();
    const findings = await adapter.scan(checkout());
    expect(findings).toHaveLength(2);
    expect(findings.map(({ issueMetadata }) => issueMetadata.ruleId)).toEqual([
      "oms.javascript.security.untrusted-command-exec",
      "oms.javascript.security.dynamic-eval",
    ]);
    expect(findings.some(({ trace }) => trace === undefined)).toBe(true);
    expect(findings.some(({ trace }) => trace?.map(({ kind }) => kind).join(",") === "source,propagation,sink")).toBe(true);

    const zeroRoot = await makeTemporaryDirectory("oms-opengrep-zero-");
    await cp(join(fixtureRoot, "zero-findings.js"), join(zeroRoot, "zero-findings.js"));
    expect(await adapter.scan(checkout(zeroRoot))).toEqual([]);
  });

  it("cannot be altered or suppressed by repository ignore, nosem, or config files", async () => {
    const root = await makeTemporaryDirectory("oms-opengrep-hostile-");
    await writeFile(join(root, "target.js"), "eval(userInput); // nosem\n");
    await writeFile(join(root, ".gitignore"), "target.js\n");
    await writeFile(join(root, ".semgrepignore"), "target.js\n");
    await writeFile(join(root, ".semgrep.yml"), JSON.stringify({
      rules: [{
        id: "repository.rule.must.not.load",
        languages: ["javascript"],
        message: "repository rule",
        severity: "ERROR",
        pattern: "JSON.parse(...)"
      }],
    }));
    await writeFile(join(root, "safe.js"), "JSON.parse(payload);\n");
    await mkdir(join(root, "node_modules"));
    await writeFile(join(root, "node_modules/ignored.js"), "eval(ignoredInput);\n");
    await cp(join(fixtureRoot, "zero-findings.js"), join(root, "ignored-copy.js"));

    const executable = await requireInstalledOpenGrep();
    const findings = await new OpenGrepScannerAdapter(adapterOptions(new NodeProcessRunner(), { executable })).scan(checkout(root));
    expect(findings).toHaveLength(1);
    expect(findings[0]?.issueMetadata.ruleId).toBe("oms.javascript.security.dynamic-eval");
    expect(findings[0]?.primaryLocation.file).toBe("target.js");
    expect(JSON.stringify(findings)).not.toContain("repository.rule.must.not.load");
  });

  it("scans accepted JavaScript targets larger than one megabyte instead of silently skipping them", async () => {
    const root = await makeTemporaryDirectory("oms-opengrep-large-target-");
    const source = `/*${"x".repeat(1_000_100)}*/\neval(untrustedInput);\n`;
    expect(Buffer.byteLength(source, "utf8")).toBeGreaterThan(1_000_000);
    await writeFile(join(root, "large.js"), source);

    const executable = await requireInstalledOpenGrep();
    const findings = await new OpenGrepScannerAdapter(adapterOptions(new NodeProcessRunner(), { executable })).scan(checkout(root));
    expect(findings).toHaveLength(1);
    expect(findings[0]?.issueMetadata.ruleId).toBe("oms.javascript.security.dynamic-eval");
    expect(findings[0]?.primaryLocation.file).toBe("large.js");
  }, 35_000);
});
