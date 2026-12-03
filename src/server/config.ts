import { isAbsolute, resolve } from "node:path";
import { homedir } from "node:os";
import { z } from "zod";

const integerFromEnvironment = (fallback: number) =>
  z.preprocess((value) => value ?? fallback, z.coerce.number().int().positive());

const containsAsciiControl = (value: string) => [...value].some((character) => {
  const codePoint = character.codePointAt(0) ?? 0;
  return codePoint <= 31 || codePoint === 127;
});

const executableNameSchema = z.string().min(1).max(4_096).superRefine((value, context) => {
  const isBareName = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u.test(value);
  const isAbsolutePath = isAbsolute(value);
  if (containsAsciiControl(value) || value.startsWith("-") || (!isBareName && !isAbsolutePath)) {
    context.addIssue({
      code: "custom",
      message: "Executable must be a safe bare command name or an absolute path",
    });
  }
});

const absoluteDirectorySchema = z.string().min(1).max(4_096).superRefine((value, context) => {
  if (containsAsciiControl(value) || !isAbsolute(value)) {
    context.addIssue({ code: "custom", message: "Directory must be an absolute path without control characters" });
  }
});

const loopbackHosts = new Set(["127.0.0.1", "::1", "localhost"]);

const environmentSchema = z.object({
  NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
  HOST: z.string().min(1).max(253).refine(
    (value) => !/[\s/\\]/u.test(value) && [...value].every((character) => {
      const codePoint = character.codePointAt(0) ?? 0;
      return codePoint >= 32 && codePoint !== 127;
    }),
    "HOST must be a hostname or IP address without paths or control characters",
  ).default("127.0.0.1"),
  PORT: integerFromEnvironment(3000).pipe(z.number().max(65_535)),
  DATABASE_PATH: z.string().min(1).default(".data/oh-my-scan.sqlite"),
  GIT_EXECUTABLE: executableNameSchema.default("git"),
  OPENGREP_EXECUTABLE: executableNameSchema.default("opengrep"),
  CODEX_EXECUTABLE: executableNameSchema.default("codex"),
  CODEX_HOME: absoluteDirectorySchema,
  JOB_TIMEOUT_MS: integerFromEnvironment(1_800_000),
  GIT_COMMAND_TIMEOUT_MS: integerFromEnvironment(60_000),
  OPENGREP_COMMAND_TIMEOUT_MS: integerFromEnvironment(60_000),
  CODEX_COMMAND_TIMEOUT_MS: integerFromEnvironment(60_000),
  MAX_PROCESS_INPUT_BYTES: integerFromEnvironment(1_000_000),
  MAX_PROCESS_OUTPUT_BYTES: integerFromEnvironment(1_000_000),
  MAX_GIT_OBJECT_DATABASE_BYTES: integerFromEnvironment(50_000_000),
  MAX_PROMPT_BYTES: integerFromEnvironment(1_000_000),
  MAX_MODEL_OUTPUT_BYTES: integerFromEnvironment(500_000),
  MAX_SOURCE_CONTEXT_BYTES: integerFromEnvironment(500_000),
  MAX_REPOSITORY_BYTES: integerFromEnvironment(25_000_000),
  MAX_REPOSITORY_FILES: integerFromEnvironment(5_000),
  MAX_FINDINGS: integerFromEnvironment(10_000),
  JSON_BODY_LIMIT_BYTES: integerFromEnvironment(65_536),
  SHUTDOWN_TIMEOUT_MS: integerFromEnvironment(1_810_000),
}).superRefine((value, context) => {
  if (value.NODE_ENV === "production" && !loopbackHosts.has(value.HOST)) {
    context.addIssue({
      code: "custom",
      path: ["HOST"],
      message: "Production HOST must resolve to an explicit loopback address",
    });
  }
  const longestCommandTimeout = Math.max(
    value.GIT_COMMAND_TIMEOUT_MS,
    value.OPENGREP_COMMAND_TIMEOUT_MS,
    value.CODEX_COMMAND_TIMEOUT_MS,
  );
  if (value.JOB_TIMEOUT_MS <= longestCommandTimeout) {
    context.addIssue({
      code: "custom",
      path: ["JOB_TIMEOUT_MS"],
      message: "JOB_TIMEOUT_MS must be greater than every command timeout",
    });
  }
  if (value.MAX_PROMPT_BYTES > value.MAX_PROCESS_INPUT_BYTES) {
    context.addIssue({
      code: "custom",
      path: ["MAX_PROMPT_BYTES"],
      message: "MAX_PROMPT_BYTES must not exceed MAX_PROCESS_INPUT_BYTES",
    });
  }
  if (value.MAX_MODEL_OUTPUT_BYTES > value.MAX_PROCESS_OUTPUT_BYTES) {
    context.addIssue({
      code: "custom",
      path: ["MAX_MODEL_OUTPUT_BYTES"],
      message: "MAX_MODEL_OUTPUT_BYTES must not exceed MAX_PROCESS_OUTPUT_BYTES",
    });
  }
  if (value.MAX_SOURCE_CONTEXT_BYTES > value.MAX_PROMPT_BYTES) {
    context.addIssue({
      code: "custom",
      path: ["MAX_SOURCE_CONTEXT_BYTES"],
      message: "MAX_SOURCE_CONTEXT_BYTES must not exceed MAX_PROMPT_BYTES",
    });
  }
  if (value.SHUTDOWN_TIMEOUT_MS <= value.JOB_TIMEOUT_MS) {
    context.addIssue({
      code: "custom",
      path: ["SHUTDOWN_TIMEOUT_MS"],
      message: "SHUTDOWN_TIMEOUT_MS must be greater than JOB_TIMEOUT_MS",
    });
  }
});

export interface AppConfig {
  nodeEnv: "development" | "test" | "production";
  host: string;
  port: number;
  databasePath: string;
  gitExecutable: string;
  opengrepExecutable: string;
  codexExecutable: string;
  codexHome: string;
  codexModel: "gpt-6-luna";
  codexInitialEffort: "medium";
  codexRetryEffort: "low";
  jobTimeoutMs: number;
  gitCommandTimeoutMs: number;
  opengrepCommandTimeoutMs: number;
  codexCommandTimeoutMs: number;
  maxProcessInputBytes: number;
  maxProcessOutputBytes: number;
  maxGitObjectDatabaseBytes: number;
  maxPromptBytes: number;
  maxModelOutputBytes: number;
  maxSourceContextBytes: number;
  maxRepositoryBytes: number;
  maxRepositoryFiles: number;
  maxFindings: number;
  jsonBodyLimitBytes: number;
  shutdownTimeoutMs: number;
  clientDistPath: string;
}

export function loadConfig(
  environment: NodeJS.ProcessEnv = process.env,
  workingDirectory = process.cwd(),
  userHome = homedir(),
): AppConfig {
  const parsed = environmentSchema.parse({
    ...environment,
    CODEX_HOME: environment.CODEX_HOME ?? resolve(userHome, ".codex"),
  });
  return {
    nodeEnv: parsed.NODE_ENV,
    host: parsed.HOST,
    port: parsed.PORT,
    databasePath: resolve(workingDirectory, parsed.DATABASE_PATH),
    gitExecutable: parsed.GIT_EXECUTABLE,
    opengrepExecutable: parsed.OPENGREP_EXECUTABLE,
    codexExecutable: parsed.CODEX_EXECUTABLE,
    codexHome: parsed.CODEX_HOME,
    codexModel: "gpt-6-luna",
    codexInitialEffort: "medium",
    codexRetryEffort: "low",
    jobTimeoutMs: parsed.JOB_TIMEOUT_MS,
    gitCommandTimeoutMs: parsed.GIT_COMMAND_TIMEOUT_MS,
    opengrepCommandTimeoutMs: parsed.OPENGREP_COMMAND_TIMEOUT_MS,
    codexCommandTimeoutMs: parsed.CODEX_COMMAND_TIMEOUT_MS,
    maxProcessInputBytes: parsed.MAX_PROCESS_INPUT_BYTES,
    maxProcessOutputBytes: parsed.MAX_PROCESS_OUTPUT_BYTES,
    maxGitObjectDatabaseBytes: parsed.MAX_GIT_OBJECT_DATABASE_BYTES,
    maxPromptBytes: parsed.MAX_PROMPT_BYTES,
    maxModelOutputBytes: parsed.MAX_MODEL_OUTPUT_BYTES,
    maxSourceContextBytes: parsed.MAX_SOURCE_CONTEXT_BYTES,
    maxRepositoryBytes: parsed.MAX_REPOSITORY_BYTES,
    maxRepositoryFiles: parsed.MAX_REPOSITORY_FILES,
    maxFindings: parsed.MAX_FINDINGS,
    jsonBodyLimitBytes: parsed.JSON_BODY_LIMIT_BYTES,
    shutdownTimeoutMs: parsed.SHUTDOWN_TIMEOUT_MS,
    clientDistPath: resolve(workingDirectory, "dist/client"),
  };
}
