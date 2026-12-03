import { describe, expect, it } from "vitest";
import { resolveApiTarget } from "../../vite.config.js";
import { loadConfig } from "./config.js";

describe("loadConfig", () => {
  it("loads defaults relative to the working directory", () => {
    const config = loadConfig({}, "/workspace", "/home/tester");
    expect(config).toMatchObject({
      host: "127.0.0.1",
      port: 3000,
      databasePath: "/workspace/.data/oh-my-scan.sqlite",
      clientDistPath: "/workspace/dist/client",
      gitExecutable: "git",
      opengrepExecutable: "opengrep",
      codexExecutable: "codex",
      codexHome: "/home/tester/.codex",
      codexModel: "gpt-6-luna",
      codexInitialEffort: "medium",
      codexRetryEffort: "low",
      jobTimeoutMs: 1_800_000,
      gitCommandTimeoutMs: 60_000,
      opengrepCommandTimeoutMs: 60_000,
      codexCommandTimeoutMs: 60_000,
      maxProcessInputBytes: 1_000_000,
      maxProcessOutputBytes: 1_000_000,
      maxGitObjectDatabaseBytes: 50_000_000,
      maxPromptBytes: 1_000_000,
      maxModelOutputBytes: 500_000,
      maxSourceContextBytes: 500_000,
      maxFindings: 10_000,
      jsonBodyLimitBytes: 65_536,
      shutdownTimeoutMs: 1_810_000,
    });
  });

  it("keeps the whole-job budget above individual commands and shutdown above the job", () => {
    const config = loadConfig({});
    expect(config.jobTimeoutMs).toBeGreaterThan(config.codexCommandTimeoutMs);
    expect(config.shutdownTimeoutMs).toBeGreaterThan(config.jobTimeoutMs);
    expect(config.codexCommandTimeoutMs).toBe(60_000);
  });

  it("rejects invalid bounds", () => {
    expect(() => loadConfig({ PORT: "70000" })).toThrow();
    expect(() => loadConfig({ JOB_TIMEOUT_MS: "0" })).toThrow();
    expect(() => loadConfig({ MAX_FINDINGS: "-1" })).toThrow();
    expect(() => loadConfig({ JSON_BODY_LIMIT_BYTES: "nope" })).toThrow();
    expect(() => loadConfig({ HOST: "127.0.0.1/private" })).toThrow();
    expect(() => loadConfig({ JOB_TIMEOUT_MS: "100", SHUTDOWN_TIMEOUT_MS: "100" })).toThrow();
    expect(() => loadConfig({ GIT_EXECUTABLE: "bin/git" })).toThrow();
    expect(() => loadConfig({ OPENGREP_EXECUTABLE: "../opengrep" })).toThrow();
    expect(() => loadConfig({ CODEX_EXECUTABLE: "codex --dangerous" })).toThrow();
    expect(() => loadConfig({ CODEX_HOME: ".codex" })).toThrow();
    expect(() => loadConfig({ CODEX_HOME: `/safe/.codex${String.fromCharCode(0)}` })).toThrow();
    expect(() => loadConfig({ JOB_TIMEOUT_MS: "60000" })).toThrow();
    expect(() => loadConfig({ MAX_PROCESS_INPUT_BYTES: "100", MAX_PROMPT_BYTES: "101" })).toThrow();
    expect(() => loadConfig({ MAX_PROCESS_OUTPUT_BYTES: "100", MAX_MODEL_OUTPUT_BYTES: "101" })).toThrow();
    expect(() => loadConfig({ MAX_GIT_OBJECT_DATABASE_BYTES: "0" })).toThrow();
    expect(() => loadConfig({ MAX_PROMPT_BYTES: "100", MAX_SOURCE_CONTEXT_BYTES: "101" })).toThrow();
    expect(() => loadConfig({ NODE_ENV: "production", HOST: "0.0.0.0" })).toThrow();
    expect(() => loadConfig({ NODE_ENV: "production", HOST: "example.com" })).toThrow();
    expect(loadConfig({ NODE_ENV: "production", HOST: "::1" }).host).toBe("::1");
  });

  it("accepts safe bare executable names and absolute executable paths", () => {
    expect(loadConfig({ GIT_EXECUTABLE: "git-2.1" }).gitExecutable).toBe("git-2.1");
    const absoluteOpenGrep = "/opt/oh-my-scan-tools/opengrep";
    expect(loadConfig({ OPENGREP_EXECUTABLE: absoluteOpenGrep }).opengrepExecutable).toBe(absoluteOpenGrep);
    expect(loadConfig({ CODEX_HOME: "/srv/oh-my-scan/codex" }).codexHome).toBe("/srv/oh-my-scan/codex");
  });

  it("rejects executable options, controls, and relative paths containing separators", () => {
    for (const executable of ["--version", "bin/opengrep", "..\\opengrep", "opengrep --json", "opengrep\n--json", `open${String.fromCharCode(0)}grep`]) {
      expect(() => loadConfig({ OPENGREP_EXECUTABLE: executable }), executable).toThrow();
    }
  });
});

describe("development API target", () => {
  it("normalizes wildcard hosts, brackets IPv6 literals, and honors an override", () => {
    expect(resolveApiTarget({})).toBe("http://127.0.0.1:3000");
    expect(resolveApiTarget({ HOST: "0.0.0.0", PORT: "4000" })).toBe("http://127.0.0.1:4000");
    expect(resolveApiTarget({ HOST: "::1", PORT: "4000" })).toBe("http://[::1]:4000");
    expect(resolveApiTarget({ VITE_API_TARGET: "http://backend.local:4567" })).toBe("http://backend.local:4567");
  });
});
