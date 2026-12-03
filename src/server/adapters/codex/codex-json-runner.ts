import { chmod, lstat, mkdir, mkdtemp, readFile, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { delimiter, dirname, isAbsolute, join, resolve } from "node:path";
import type { ProcessResult, ProcessRunnerPort } from "../../ports.js";
import { ProcessRunError } from "../../process/errors.js";
import { CodexAnalysisError } from "./errors.js";
import { parseStrictJson } from "./json.js";
import {
  validateTransportJsonSchema,
  type CodexTransportContract,
} from "./transport-schemas.js";

const MODEL = "gpt-6-luna";
const EFFORTS = ["medium", "low"] as const;
const MAX_SCHEMA_BYTES = 100_000;
const MAX_AUTH_BYTES = 1_000_000;
const MAX_MODEL_CATALOG_BYTES = 100_000;
const VERSION = /^codex-cli (\d+)\.(\d+)\.(\d+)$/u;
const PROTOCOL_DEVELOPER_SENTINEL = "OMS_CODEX_PROTOCOL_DEVELOPER_7f9a3d";
const PROTOCOL_USER_SENTINEL = "OMS_CODEX_PROTOCOL_USER_2b641e";
const REQUIRED_EXEC_HELP = [
  "--model",
  "--sandbox",
  "--skip-git-repo-check",
  "--ephemeral",
  "--ignore-rules",
  "--output-schema",
  "--color",
  "--disable",
] as const;

const REQUIRED_DEBUG_HELP = ["prompt-input"] as const;
const REQUIRED_APP_SERVER_HELP = ["--strict-config", "--print-startup-config"] as const;

export const DISABLED_CODEX_FEATURES = [
  "agent_message_board",
  "apps",
  "artifact",
  "browser_use",
  "browser_use_external",
  "browser_use_full_cdp_access",
  "code_mode",
  "code_mode_host",
  "code_mode_only",
  "computer_use",
  "enable_mcp_apps",
  "goals",
  "hooks",
  "image_generation",
  "in_app_browser",
  "multi_agent",
  "multi_agent_v2",
  "plugins",
  "recommended_plugins",
  "remote_plugin",
  "request_permissions_tool",
  "shell_tool",
  "skill_search",
  "sleep_tool",
  "standalone_web_search",
  "tool_suggest",
  "unified_exec",
  "unified_exec_tty",
  "view_image",
] as const;

export interface CodexJsonRunnerOptions {
  processRunner: ProcessRunnerPort;
  executable: string;
  codexHome: string;
  commandTimeoutMs: number;
  maxProcessInputBytes: number;
  maxProcessOutputBytes: number;
  maxPromptBytes: number;
  maxModelOutputBytes: number;
  temporaryRoot?: string;
}

function positiveSafeInteger(value: number): boolean {
  return Number.isSafeInteger(value) && value > 0;
}

function executablePath(executable: string): string {
  const nodeDirectory = dirname(process.execPath);
  if (isAbsolute(executable)) return nodeDirectory;
  const entries = [nodeDirectory, ...(process.env.PATH ?? "").split(delimiter)]
    .filter((entry) => isAbsolute(entry) && entry.length <= 4_096 && [...entry].every((character) => {
      const codePoint = character.codePointAt(0) ?? 0;
      return codePoint >= 32 && codePoint !== 127;
    }));
  const unique = [...new Set(entries)].slice(0, 128);
  const value = unique.join(delimiter);
  return Buffer.byteLength(value, "utf8") <= 16_384 ? value : nodeDirectory;
}

function isAborted(error: unknown): boolean {
  return (error instanceof CodexAnalysisError && error.code === "aborted")
    || (error instanceof ProcessRunError && error.code === "aborted");
}

function throwIfAborted(signal: AbortSignal | undefined): void {
  try {
    if (signal?.aborted === true) throw new CodexAnalysisError("aborted");
  } catch (error) {
    if (error instanceof CodexAnalysisError) throw error;
    throw new CodexAnalysisError("invalid_request");
  }
}

function containsForbiddenPath(value: unknown, forbidden: readonly string[]): boolean {
  if (typeof value === "string") return forbidden.some((path) => value.includes(path));
  if (Array.isArray(value)) return value.some((entry) => containsForbiddenPath(entry, forbidden));
  if (typeof value === "object" && value !== null) {
    return Object.values(value).some((entry) => containsForbiddenPath(entry, forbidden));
  }
  return false;
}

function isMissingFile(error: unknown): boolean {
  return typeof error === "object" && error !== null && "code" in error && error.code === "ENOENT";
}

function tomlString(value: string): string {
  return JSON.stringify(value);
}

function protocolConfig(developerInstructions: string, modelCatalogPath: string): string {
  return `model = ${tomlString(MODEL)}
model_catalog_json = ${tomlString(modelCatalogPath)}
approval_policy = "never"
sandbox_mode = "read-only"
instructions = ""
developer_instructions = ${tomlString(developerInstructions)}
include_permissions_instructions = false
include_apps_instructions = false
include_collaboration_mode_instructions = false
include_environment_context = false
experimental_use_unified_exec_tool = false
web_search = "disabled"
project_doc_max_bytes = 0

[agents]
enabled = false

[features]
skip_host_skill_discovery = true

[skills]
include_instructions = false

[tools.experimental_request_user_input]
enabled = false

[tools.update_plan]
enabled = false
`;
}

function modelCatalog(): string {
  return JSON.stringify({
    models: [{
      slug: MODEL,
      display_name: "GPT-6-Luna",
      description: "Oh My Scan analysis model",
      base_instructions: "",
      model_messages: null,
      default_reasoning_level: "medium",
      supported_reasoning_levels: [
        { effort: "low", description: "Low" },
        { effort: "medium", description: "Medium" },
      ],
      shell_type: "disabled",
      visibility: "list",
      supported_in_api: true,
      priority: 1,
      availability_nux: null,
      upgrade: null,
      include_skills_usage_instructions: false,
      include_plugin_usage_instructions: false,
      include_apps_usage_instructions: false,
      supports_reasoning_summary_parameter: true,
      default_reasoning_summary: "none",
      support_verbosity: false,
      default_verbosity: null,
      apply_patch_tool_type: null,
      truncation_policy: { mode: "tokens", limit: 10_000 },
      experimental_supported_tools: [],
      input_modalities: ["text"],
      supports_search_tool: false,
      supports_experimental_context: false,
      use_responses_lite: true,
      supports_reasoning_effort_updates: false,
      node_repl_auto_review_required: false,
      node_repl_disabled: true,
      tool_mode: "direct",
      multi_agent_version: null,
      multi_agent_reasoning_effort: null,
    }],
  });
}

function hasExactKeys(record: Record<string, unknown>, expected: readonly string[]): boolean {
  const actual = Object.keys(record).sort();
  const keys = [...expected].sort();
  return actual.length === keys.length && actual.every((key, index) => key === keys[index]);
}

function promptInputEvidenceIsSafe(raw: string, expectedDeveloperInstructions: string): boolean {
  let value: unknown;
  try {
    value = parseStrictJson(raw);
  } catch {
    return false;
  }
  if (!Array.isArray(value) || value.length !== 2) return false;
  const [developerItem, userItem] = value;
  const exactMessage = (item: unknown, role: "developer" | "user", text: string): boolean => {
    if (typeof item !== "object" || item === null || Array.isArray(item)) return false;
    const message = item as Record<string, unknown>;
    if (
      !hasExactKeys(message, ["content", "id", "internal_chat_message_metadata_passthrough", "role", "type"])
      || message.type !== "message"
      || message.role !== role
      || typeof message.id !== "string"
      || !/^msg_[A-Za-z0-9_-]{1,128}$/u.test(message.id)
      || typeof message.internal_chat_message_metadata_passthrough !== "object"
      || message.internal_chat_message_metadata_passthrough === null
      || Array.isArray(message.internal_chat_message_metadata_passthrough)
      || !Array.isArray(message.content)
      || message.content.length !== 1
    ) return false;
    const content = message.content[0];
    if (typeof content !== "object" || content === null || Array.isArray(content)) return false;
    const part = content as Record<string, unknown>;
    return hasExactKeys(part, ["type", "text"])
      && part.type === "input_text"
      && part.text === text;
  };
  return exactMessage(developerItem, "developer", expectedDeveloperInstructions)
    && exactMessage(userItem, "user", PROTOCOL_USER_SENTINEL);
}

async function validateCanonicalDirectory(path: string): Promise<void> {
  const info = await lstat(path);
  const canonical = await realpath(path);
  if (!info.isDirectory() || info.isSymbolicLink() || canonical !== path) throw new Error("invalid directory");
}

export class CodexJsonRunner {
  private readonly codexHome: string;
  private readonly temporaryRoot: string;
  private readonly environmentPath: string;

  constructor(private readonly options: CodexJsonRunnerOptions) {
    if (!isAbsolute(options.codexHome) || (options.temporaryRoot !== undefined && !isAbsolute(options.temporaryRoot))) {
      throw new CodexAnalysisError("unavailable");
    }
    this.codexHome = resolve(options.codexHome);
    this.temporaryRoot = resolve(options.temporaryRoot ?? tmpdir());
    this.environmentPath = executablePath(options.executable);
    if (
      typeof options.executable !== "string"
      || options.executable.length === 0
      || !positiveSafeInteger(options.commandTimeoutMs)
      || !positiveSafeInteger(options.maxProcessInputBytes)
      || !positiveSafeInteger(options.maxProcessOutputBytes)
      || !positiveSafeInteger(options.maxPromptBytes)
      || !positiveSafeInteger(options.maxModelOutputBytes)
      || options.maxPromptBytes > options.maxProcessInputBytes
      || options.maxModelOutputBytes > options.maxProcessOutputBytes
    ) {
      throw new CodexAnalysisError("unavailable");
    }
  }

  async verifyReadiness(signal?: AbortSignal): Promise<void> {
    throwIfAborted(signal);
    try {
      await this.withTemporaryDirectory(async (workspace, root) => {
        const isolatedCodexHome = await this.prepareCodexHome(root, PROTOCOL_DEVELOPER_SENTINEL, true);
        await this.verifyProtocolSnapshot(
          workspace,
          isolatedCodexHome,
          PROTOCOL_DEVELOPER_SENTINEL,
          signal,
        );
      });
    } catch (error) {
      if (isAborted(error)) throw new CodexAnalysisError("aborted");
      if (error instanceof CodexAnalysisError && error.code === "unsupported_protocol") throw error;
      throw new CodexAnalysisError("unavailable");
    }
  }

  async run<T>(
    developerInstructions: string,
    userPrompt: string,
    transportContract: CodexTransportContract<T>,
    semanticValidation: (value: T) => T,
    signal?: AbortSignal,
  ): Promise<T> {
    throwIfAborted(signal);
    if (
      typeof developerInstructions !== "string"
      || developerInstructions.length === 0
      || typeof userPrompt !== "string"
      || userPrompt.length === 0
      || Buffer.byteLength(developerInstructions, "utf8") + Buffer.byteLength(userPrompt, "utf8") > this.options.maxPromptBytes
    ) {
      throw new CodexAnalysisError("invalid_request");
    }
    let schemaDocument: string;
    try {
      validateTransportJsonSchema(transportContract.jsonSchema);
      schemaDocument = JSON.stringify(transportContract.jsonSchema);
      if (Buffer.byteLength(schemaDocument, "utf8") > MAX_SCHEMA_BYTES) throw new Error("schema too large");
    } catch {
      throw new CodexAnalysisError("invalid_request");
    }

    let protocolFailures = 0;
    for (const effort of EFFORTS) {
      throwIfAborted(signal);
      try {
        return await this.runAttempt(
          developerInstructions,
          userPrompt,
          schemaDocument,
          transportContract,
          semanticValidation,
          effort,
          signal,
        );
      } catch (error) {
        if (isAborted(error)) throw new CodexAnalysisError("aborted");
        if (error instanceof CodexAnalysisError && error.code === "unsupported_protocol") {
          protocolFailures += 1;
        }
      }
    }
    if (protocolFailures === EFFORTS.length) throw new CodexAnalysisError("unsupported_protocol");
    throw new CodexAnalysisError("analysis_failed");
  }

  private async runAttempt<T>(
    developerInstructions: string,
    userPrompt: string,
    schemaDocument: string,
    transportContract: CodexTransportContract<T>,
    semanticValidation: (value: T) => T,
    effort: typeof EFFORTS[number],
    signal?: AbortSignal,
  ): Promise<T> {
    return this.withTemporaryDirectory(async (workspace, root) => {
      const isolatedCodexHome = await this.prepareCodexHome(root, developerInstructions, true);
      const schemaPath = join(root, "output-schema.json");
      await writeFile(schemaPath, schemaDocument, { encoding: "utf8", flag: "wx", mode: 0o600 });
      await this.verifyProtocolSnapshot(
        workspace,
        isolatedCodexHome,
        developerInstructions,
        signal,
      );
      const result = await this.runProcess(
        workspace,
        isolatedCodexHome,
        this.analysisArguments(schemaPath, effort),
        userPrompt,
        signal,
      );
      if (
        result.exitCode !== 0
        || Buffer.byteLength(result.stdout, "utf8") > this.options.maxModelOutputBytes
      ) {
        throw new Error("analysis process failed");
      }
      const raw = parseStrictJson(result.stdout);
      const parsed = transportContract.decode(raw);
      if (containsForbiddenPath(parsed, [workspace, root, this.codexHome, isolatedCodexHome])) {
        throw new Error("analysis output exposed a local path");
      }
      return semanticValidation(parsed);
    });
  }

  private analysisArguments(
    schemaPath: string,
    effort: typeof EFFORTS[number],
  ): string[] {
    return [
      "--no-daemon",
      ...DISABLED_CODEX_FEATURES.flatMap((feature) => ["--disable", feature]),
      "--ask-for-approval", "never",
      "exec",
      "--strict-config",
      "--model", MODEL,
      "--sandbox", "read-only",
      "--skip-git-repo-check",
      "--ephemeral",
      "--ignore-rules",
      "--color", "never",
      "--output-schema", schemaPath,
      "-c", `model_reasoning_effort="${effort}"`,
      "-c", "mcp_servers={}",
      "-c", "shell_environment_policy.inherit=\"none\"",
      "-",
    ];
  }

  private protocolProbeArguments(): string[] {
    return [
      "--no-daemon",
      ...DISABLED_CODEX_FEATURES.flatMap((feature) => ["--disable", feature]),
      "debug",
      "prompt-input",
      "-c", "mcp_servers={}",
      PROTOCOL_USER_SENTINEL,
    ];
  }

  private strictConfigProbeArguments(): string[] {
    return [
      "--no-daemon",
      ...DISABLED_CODEX_FEATURES.flatMap((feature) => ["--disable", feature]),
      "app-server",
      "--strict-config",
      "--print-startup-config",
    ];
  }

  private async verifyProtocolSnapshot(
    workspace: string,
    isolatedCodexHome: string,
    expectedDeveloperInstructions: string,
    signal: AbortSignal | undefined,
  ): Promise<void> {
    const versionResult = await this.runProcess(workspace, isolatedCodexHome, ["--version"], undefined, signal);
    if (versionResult.exitCode !== 0 || !VERSION.test(versionResult.stdout.trimEnd())) {
      throw new CodexAnalysisError("unsupported_protocol");
    }
    const rootHelp = await this.runProcess(workspace, isolatedCodexHome, ["--help"], undefined, signal);
    const execHelp = await this.runProcess(workspace, isolatedCodexHome, ["exec", "--help"], undefined, signal);
    const debugHelp = await this.runProcess(workspace, isolatedCodexHome, ["debug", "--help"], undefined, signal);
    const appServerHelp = await this.runProcess(workspace, isolatedCodexHome, ["app-server", "--help"], undefined, signal);
    if (
      rootHelp.exitCode !== 0
      || execHelp.exitCode !== 0
      || !rootHelp.stdout.includes("--no-daemon")
      || !rootHelp.stdout.includes("--ask-for-approval")
      || REQUIRED_EXEC_HELP.some((option) => !execHelp.stdout.includes(option))
      || debugHelp.exitCode !== 0
      || REQUIRED_DEBUG_HELP.some((option) => !debugHelp.stdout.includes(option))
      || appServerHelp.exitCode !== 0
      || REQUIRED_APP_SERVER_HELP.some((option) => !appServerHelp.stdout.includes(option))
    ) throw new CodexAnalysisError("unsupported_protocol");
    const strictConfig = await this.runProcess(
      workspace,
      isolatedCodexHome,
      this.strictConfigProbeArguments(),
      undefined,
      signal,
    );
    if (strictConfig.exitCode !== 0) throw new CodexAnalysisError("unsupported_protocol");
    const promptInput = await this.runProcess(
      workspace,
      isolatedCodexHome,
      this.protocolProbeArguments(),
      undefined,
      signal,
    );
    if (
      promptInput.exitCode !== 0
      || !promptInputEvidenceIsSafe(promptInput.stdout, expectedDeveloperInstructions)
    ) throw new CodexAnalysisError("unsupported_protocol");
  }

  private async runProcess(
    cwd: string,
    isolatedCodexHome: string,
    args: readonly string[],
    stdin: string | undefined,
    signal: AbortSignal | undefined,
  ): Promise<ProcessResult> {
    try {
      return await this.options.processRunner.run({
        executable: this.options.executable,
        args,
        cwd,
        environment: {
          CODEX_HOME: isolatedCodexHome,
          HOME: cwd,
          LANG: "C.UTF-8",
          LC_ALL: "C.UTF-8",
          NO_COLOR: "1",
          PATH: this.environmentPath,
          TMPDIR: cwd,
          XDG_CACHE_HOME: cwd,
          XDG_CONFIG_HOME: cwd,
          XDG_DATA_HOME: cwd,
        },
        stdin,
        timeoutMs: this.options.commandTimeoutMs,
        maxInputBytes: this.options.maxProcessInputBytes,
        maxOutputBytes: this.options.maxProcessOutputBytes,
        signal,
      });
    } catch (error) {
      if (error instanceof ProcessRunError && error.code === "aborted") {
        throw new CodexAnalysisError("aborted");
      }
      throw new Error("analysis process unavailable");
    }
  }

  private async prepareCodexHome(
    root: string,
    developerInstructions: string,
    includeAuthentication: boolean,
  ): Promise<string> {
    const isolatedCodexHome = join(root, "codex-home");
    const modelCatalogPath = join(root, "model-catalog.json");
    const modelCatalogDocument = modelCatalog();
    if (Buffer.byteLength(modelCatalogDocument, "utf8") > MAX_MODEL_CATALOG_BYTES) {
      throw new Error("model catalog too large");
    }
    await mkdir(isolatedCodexHome, { mode: 0o700 });
    await validateCanonicalDirectory(isolatedCodexHome);
    if (includeAuthentication) {
      const source = join(this.codexHome, "auth.json");
      let info: Awaited<ReturnType<typeof lstat>> | undefined;
      try {
        info = await lstat(source);
      } catch (error) {
        if (!isMissingFile(error)) throw error;
      }
      if (info !== undefined) {
        const canonical = await realpath(source);
        if (
          !info.isFile()
          || info.isSymbolicLink()
          || info.size > MAX_AUTH_BYTES
          || dirname(canonical) !== this.codexHome
        ) throw new Error("invalid authentication file");
        const authentication = await readFile(source);
        if (authentication.byteLength > MAX_AUTH_BYTES) throw new Error("authentication file too large");
        await writeFile(join(isolatedCodexHome, "auth.json"), authentication, { flag: "wx", mode: 0o600 });
      }
    }
    await writeFile(
      modelCatalogPath,
      modelCatalogDocument,
      { encoding: "utf8", flag: "wx", mode: 0o600 },
    );
    await writeFile(
      join(isolatedCodexHome, "config.toml"),
      protocolConfig(developerInstructions, modelCatalogPath),
      { encoding: "utf8", flag: "wx", mode: 0o600 },
    );
    return isolatedCodexHome;
  }

  private async withTemporaryDirectory<T>(operation: (workspace: string, root: string) => Promise<T>): Promise<T> {
    let root: string | undefined;
    let result: T | undefined;
    let failure: unknown;
    try {
      await validateCanonicalDirectory(this.codexHome);
      await validateCanonicalDirectory(this.temporaryRoot);
      root = await mkdtemp(join(this.temporaryRoot, "oms-codex-"));
      await chmod(root, 0o700);
      await validateCanonicalDirectory(root);
      const workspace = join(root, "workspace");
      await mkdir(workspace, { mode: 0o700 });
      await validateCanonicalDirectory(workspace);
      result = await operation(workspace, root);
    } catch (error) {
      failure = error;
    }
    if (root !== undefined) {
      try {
        await rm(root, { force: true, recursive: true, maxRetries: 2 });
      } catch (error) {
        failure ??= error;
      }
    }
    if (failure !== undefined) throw failure;
    return result as T;
  }
}
