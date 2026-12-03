import { chmod, lstat, mkdir, mkdtemp, readFile, readdir, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, delimiter, dirname, isAbsolute, join, resolve } from "node:path";
import type { RemediationModelOutput, TriageOutput } from "../../../shared/provider-contracts.js";
import type { ProcessResult } from "../../ports.js";
import { ProcessRunError } from "../../process/errors.js";
import { CodexAnalysisError, CodexCleanupError } from "./errors.js";
import { parseStrictJson } from "./json.js";
import { DISABLED_CODEX_FEATURES, type CodexJsonRunnerOptions } from "./codex-json-runner.js";
import {
  remediationModelTransportContract,
  triageTransportContract,
  validateTransportJsonSchema,
  type CodexTransportContract,
} from "./transport-schemas.js";

const MODEL = "gpt-6-luna";
const MAX_SCHEMA_BYTES = 100_000;
const MAX_AUTH_BYTES = 1_000_000;
const MAX_MODEL_CATALOG_BYTES = 100_000;
const VERSION = /^codex-cli 0\.172\.0$/u;
const PROTOCOL_USER_SENTINEL = "OMS_CODEX_REMEDIATION_PROTOCOL_USER_7431ac";
const PROTOCOL_DEVELOPER_SENTINEL = "OMS_CODEX_REMEDIATION_PROTOCOL_DEVELOPER_a1845f";
const TEMPORARY_NAME = /^oms-remediation-codex-[A-Za-z0-9]{6}$/u;
const TEMPORARY_MARKER = ".oh-my-scan-codex-remediation.json";
const APPLY_PATCH_DESCRIPTION = "The `apply_patch` tool can be used to edit files. This is a FREEFORM tool, so do not wrap the patch in JSON.";
const APPLY_PATCH_GRAMMAR = `start: begin_patch hunk+ end_patch
begin_patch: "*** Begin Patch" LF
end_patch: "*** End Patch" LF?

hunk: add_hunk | delete_hunk | update_hunk
add_hunk: "*** Add File: " filename LF add_line+
delete_hunk: "*** Delete File: " filename LF
update_hunk: "*** Update File: " filename LF change_move? change?

filename: /(.+)/
add_line: "+" /(.*)/ LF -> line

change_move: "*** Move to: " filename LF
change: (change_context | change_line)+ eof_line?
change_context: ("@@" | "@@ " /(.+)/) LF
change_line: ("+" | "-" | " ") /(.*)/ LF
eof_line: "*** End of File" LF

%import common.LF
`;
const REMEDIATION_DISABLED_FEATURES = DISABLED_CODEX_FEATURES.filter(
  (feature) => feature !== "shell_tool" && feature !== "unified_exec",
);
const REMEDIATION_FEATURE_ARGUMENTS = [
  ...REMEDIATION_DISABLED_FEATURES.flatMap((feature) => ["--disable", feature]),
  "--enable", "shell_tool",
  "--enable", "unified_exec",
];
const REQUIRED_EXEC_HELP = [
  "--model", "--sandbox", "--skip-git-repo-check", "--ephemeral", "--ignore-rules",
  "--output-schema", "--color", "--disable",
] as const;

export type RemediationEffort = "medium" | "low";
type WorkspaceAccess = "read-only" | "workspace-write";

export interface RemediationModelAttemptResult {
  output: RemediationModelOutput;
  /** Private process/workspace paths that must never cross the persisted/API boundary. */
  forbiddenPaths: readonly string[];
}

interface WorkspaceModelAttemptResult<T> {
  output: T;
  forbiddenPaths: readonly string[];
}

export interface RemediationModelRunnerPort {
  runAttempt(
    developerInstructions: string,
    userPrompt: string,
    effort: RemediationEffort,
    workspacePath: string,
    signal?: AbortSignal,
  ): Promise<RemediationModelAttemptResult>;
}

export interface TriageWorkspaceModelRunnerPort {
  runTriage(
    developerInstructions: string,
    userPrompt: string,
    workspacePath: string,
    semanticValidation: (value: TriageOutput) => TriageOutput,
    signal?: AbortSignal,
  ): Promise<TriageOutput>;
}

export interface CodexRemediationRunnerOptions extends CodexJsonRunnerOptions {
  removeTemporaryDirectory?: (path: string) => Promise<void>;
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
  const value = [...new Set(entries)].slice(0, 128).join(delimiter);
  return Buffer.byteLength(value, "utf8") <= 16_384 ? value : nodeDirectory;
}

function throwIfAborted(signal: AbortSignal | undefined): void {
  if (signal?.aborted === true) throw new CodexAnalysisError("aborted");
}

function isAborted(error: unknown): boolean {
  return (error instanceof CodexAnalysisError && error.code === "aborted")
    || (error instanceof ProcessRunError && error.code === "aborted");
}

function isMissingFile(error: unknown): boolean {
  return typeof error === "object" && error !== null && "code" in error && error.code === "ENOENT";
}

function containsForbiddenPath(value: unknown, forbidden: readonly string[]): boolean {
  if (typeof value === "string") return forbidden.some((path) => value.includes(path));
  if (Array.isArray(value)) return value.some((entry) => containsForbiddenPath(entry, forbidden));
  if (typeof value === "object" && value !== null) {
    return Object.values(value).some((entry) => containsForbiddenPath(entry, forbidden));
  }
  return false;
}

function tomlString(value: string): string {
  return JSON.stringify(value);
}

function workspaceConfig(
  developerInstructions: string,
  catalogPath: string,
  access: WorkspaceAccess,
): string {
  return `model = ${tomlString(MODEL)}
model_catalog_json = ${tomlString(catalogPath)}
approval_policy = "never"
sandbox_mode = ${tomlString(access)}
instructions = ""
developer_instructions = ${tomlString(developerInstructions)}
include_permissions_instructions = false
include_apps_instructions = false
include_collaboration_mode_instructions = false
include_environment_context = false
experimental_use_unified_exec_tool = true
web_search = "disabled"
project_doc_max_bytes = 0

[sandbox_workspace_write]
network_access = false
writable_roots = []
exclude_tmpdir_env_var = true
exclude_slash_tmp = true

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

function workspaceCatalog(access: WorkspaceAccess): string {
  return JSON.stringify({
    models: [{
      slug: MODEL,
      display_name: "GPT-6-Luna",
      description: "Oh My Scan repository analysis model",
      base_instructions: "",
      model_messages: null,
      default_reasoning_level: "medium",
      supported_reasoning_levels: [
        { effort: "low", description: "Low" },
        { effort: "medium", description: "Medium" },
      ],
      shell_type: "unified_exec",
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
      apply_patch_tool_type: access === "workspace-write" ? "freeform" : null,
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

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? value as Record<string, unknown>
    : undefined;
}

function exactMessageMetadata(value: unknown, role: "developer" | "user"): boolean {
  const metadata = asRecord(value);
  if (
    metadata === undefined
    || !hasExactKeys(metadata, ["content_item_kinds", "content_item_metadata", "create_time", "turn_id"])
    || metadata.turn_id !== "auto-compact-0"
    || typeof metadata.create_time !== "number"
    || !Number.isFinite(metadata.create_time)
    || metadata.create_time < 0
    || !Array.isArray(metadata.content_item_kinds)
    || metadata.content_item_kinds.length !== 1
    || metadata.content_item_kinds[0] !== (role === "developer" ? "generic.developer_instructions" : "user.text")
    || !Array.isArray(metadata.content_item_metadata)
    || metadata.content_item_metadata.length !== 1
  ) return false;
  const item = asRecord(metadata.content_item_metadata[0]);
  if (item === undefined || !hasExactKeys(item, ["provenance"])) return false;
  const provenance = asRecord(item.provenance);
  if (provenance === undefined) return false;
  return role === "developer"
    ? hasExactKeys(provenance, ["from_additional_requirements", "type"])
      && provenance.type === "developer_instructions"
      && provenance.from_additional_requirements === false
    : hasExactKeys(provenance, ["type"]) && provenance.type === "user";
}

function exactMessage(item: unknown, role: "developer" | "user", text: string): boolean {
  if (typeof item !== "object" || item === null || Array.isArray(item)) return false;
  const message = item as Record<string, unknown>;
  if (
    !hasExactKeys(message, ["content", "id", "internal_chat_message_metadata_passthrough", "role", "type"])
    || message.type !== "message"
    || message.role !== role
    || typeof message.id !== "string"
    || !/^msg_[A-Za-z0-9_-]{1,128}$/u.test(message.id)
    || !exactMessageMetadata(message.internal_chat_message_metadata_passthrough, role)
    || !Array.isArray(message.content)
    || message.content.length !== 1
  ) return false;
  const content = message.content[0];
  if (typeof content !== "object" || content === null || Array.isArray(content)) return false;
  const part = content as Record<string, unknown>;
  return hasExactKeys(part, ["type", "text"])
    && part.type === "input_text"
    && part.text === text;
}

function exactScalarParameter(value: unknown, type: "string" | "number" | "boolean", description: string): boolean {
  const parameter = asRecord(value);
  return parameter !== undefined
    && hasExactKeys(parameter, ["description", "type"])
    && parameter.type === type
    && parameter.description === description;
}

function exactFunctionParameters(
  value: unknown,
  required: readonly string[],
  validators: Readonly<Record<string, (value: unknown) => boolean>>,
): boolean {
  const parameters = asRecord(value);
  if (
    parameters === undefined
    || !hasExactKeys(parameters, ["additionalProperties", "properties", "required", "type"])
    || parameters.type !== "object"
    || parameters.additionalProperties !== false
    || !Array.isArray(parameters.required)
    || parameters.required.length !== required.length
    || !parameters.required.every((entry, index) => entry === required[index])
  ) return false;
  const properties = asRecord(parameters.properties);
  return properties !== undefined
    && hasExactKeys(properties, Object.keys(validators))
    && Object.entries(validators).every(([name, validate]) => validate(properties[name]));
}

function exactFunctionTool(
  value: unknown,
  name: string,
  description: string,
  validateParameters: (value: unknown) => boolean,
): boolean {
  const tool = asRecord(value);
  return tool !== undefined
    && hasExactKeys(tool, ["description", "name", "parameters", "strict", "type"])
    && tool.type === "function"
    && tool.name === name
    && tool.description === description
    && tool.strict === false
    && validateParameters(tool.parameters);
}

function exactExecCommandTool(value: unknown): boolean {
  const outputDescription = "Output token budget. Defaults to 10000 tokens; larger requests may be capped by policy.";
  return exactFunctionTool(
    value,
    "exec_command",
    "Runs a command in a PTY, returning output or a session ID for ongoing interaction.",
    (parameters) => exactFunctionParameters(parameters, ["cmd"], {
      cmd: (entry) => exactScalarParameter(entry, "string", "Shell command to execute."),
      justification: (entry) => exactScalarParameter(entry, "string", "User-facing approval question for `require_escalated`; omit otherwise."),
      login: (entry) => exactScalarParameter(entry, "boolean", "Request login-shell startup. Omit to inherit."),
      max_output_tokens: (entry) => exactScalarParameter(entry, "number", outputDescription),
      prefix_rule: (entry) => {
        const property = asRecord(entry);
        const items = asRecord(property?.items);
        return property !== undefined
          && hasExactKeys(property, ["description", "items", "type"])
          && property.type === "array"
          && property.description === "Reusable approval prefix for `cmd`, only with `sandbox_permissions: \"require_escalated\"`; for example [\"git\", \"pull\"]."
          && items !== undefined
          && hasExactKeys(items, ["type"])
          && items.type === "string";
      },
      sandbox_permissions: (entry) => {
        const property = asRecord(entry);
        return property !== undefined
          && hasExactKeys(property, ["description", "enum", "type"])
          && property.type === "string"
          && property.description === "Per-command sandbox override. Defaults to `use_default`; use `require_escalated` for unsandboxed execution."
          && Array.isArray(property.enum)
          && property.enum.length === 2
          && property.enum[0] === "use_default"
          && property.enum[1] === "require_escalated";
      },
      shell: (entry) => exactScalarParameter(entry, "string", "Shell binary to launch. Defaults to the user's default shell."),
      workdir: (entry) => exactScalarParameter(entry, "string", "Working directory for the command. Defaults to the turn cwd."),
      yield_time_ms: (entry) => exactScalarParameter(entry, "number", "Wait before yielding output. Defaults to 10000 ms; effective range is 250-30000 ms."),
    }),
  );
}

function exactWriteStdinTool(value: unknown): boolean {
  return exactFunctionTool(
    value,
    "write_stdin",
    "Writes characters to an existing unified exec session and returns recent output.",
    (parameters) => exactFunctionParameters(parameters, ["session_id"], {
      chars: (entry) => exactScalarParameter(entry, "string", "Bytes to write to stdin. Defaults to empty, which polls without writing."),
      max_output_tokens: (entry) => exactScalarParameter(entry, "number", "Output token budget. Defaults to 10000 tokens; larger requests may be capped by policy."),
      session_id: (entry) => exactScalarParameter(entry, "number", "Identifier of the running unified exec session."),
      yield_time_ms: (entry) => exactScalarParameter(entry, "number", "Wait before yielding output. Non-empty writes default to 250 ms and cap at 30000 ms; empty polls wait 5000-300000 ms by default."),
    }),
  );
}

function exactApplyPatchTool(value: unknown): boolean {
  const toolRecord = asRecord(value);
  if (toolRecord === undefined || !hasExactKeys(toolRecord, ["description", "format", "name", "type"])) return false;
  const format = asRecord(toolRecord.format);
  return toolRecord.type === "custom"
    && toolRecord.name === "apply_patch"
    && toolRecord.description === APPLY_PATCH_DESCRIPTION
    && format !== undefined
    && hasExactKeys(format, ["definition", "syntax", "type"])
    && format.type === "grammar"
    && format.syntax === "lark"
    && format.definition === APPLY_PATCH_GRAMMAR;
}

function exactNativeTools(item: unknown, includeApplyPatch: boolean): boolean {
  const additional = asRecord(item);
  if (
    additional === undefined
    || !hasExactKeys(additional, ["id", "role", "tools", "type"])
    || additional.type !== "additional_tools"
    || typeof additional.id !== "string"
    || !/^at_[A-Za-z0-9_-]{1,128}$/u.test(additional.id)
    || additional.role !== "developer"
    || !Array.isArray(additional.tools)
    || additional.tools.length !== 1
  ) return false;
  const namespace = additional.tools[0];
  const namespaceRecord = asRecord(namespace);
  if (
    namespaceRecord === undefined
    || !hasExactKeys(namespaceRecord, ["description", "name", "tools", "type"])
    || namespaceRecord.type !== "namespace"
    || namespaceRecord.name !== "functions"
    || namespaceRecord.description !== ""
    || !Array.isArray(namespaceRecord.tools)
    || namespaceRecord.tools.length !== (includeApplyPatch ? 3 : 2)
  ) return false;
  return exactExecCommandTool(namespaceRecord.tools[0])
    && exactWriteStdinTool(namespaceRecord.tools[1])
    && (!includeApplyPatch || exactApplyPatchTool(namespaceRecord.tools[2]));
}

function nativePromptInputIsSafe(
  raw: string,
  developer: string,
  user: string,
  access: WorkspaceAccess,
): boolean {
  let value: unknown;
  try {
    value = parseStrictJson(raw);
  } catch {
    return false;
  }
  return Array.isArray(value)
    && value.length === 3
    && exactNativeTools(value[0], access === "workspace-write")
    && exactMessage(value[1], "developer", developer)
    && exactMessage(value[2], "user", user);
}

async function validateDirectory(path: string): Promise<void> {
  const info = await lstat(path);
  if (!info.isDirectory() || info.isSymbolicLink() || await realpath(path) !== path) {
    throw new CodexAnalysisError("analysis_failed");
  }
}

export class CodexRemediationRunner implements RemediationModelRunnerPort, TriageWorkspaceModelRunnerPort {
  private readonly codexHome: string;
  private readonly temporaryRoot: string;
  private readonly environmentPath: string;

  constructor(private readonly options: CodexRemediationRunnerOptions) {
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
    ) throw new CodexAnalysisError("unavailable");
  }

  async verifyReadiness(signal?: AbortSignal): Promise<void> {
    throwIfAborted(signal);
    try {
      for (const access of ["read-only", "workspace-write"] as const) {
        await this.withTemporaryDirectory(async (root) => {
          const workspace = join(root, "workspace");
          await mkdir(workspace, { mode: 0o700 });
          const isolatedHome = await this.prepareCodexHome(root, PROTOCOL_DEVELOPER_SENTINEL, access);
          await this.verifyProtocol(workspace, isolatedHome, PROTOCOL_DEVELOPER_SENTINEL, access, signal);
        });
      }
    } catch (error) {
      if (isAborted(error)) throw new CodexAnalysisError("aborted");
      if (error instanceof CodexAnalysisError && error.code === "unsupported_protocol") throw error;
      throw new CodexAnalysisError("unavailable");
    }
  }

  async runAttempt(
    developerInstructions: string,
    userPrompt: string,
    effort: RemediationEffort,
    workspacePath: string,
    signal?: AbortSignal,
  ): Promise<RemediationModelAttemptResult> {
    return this.runWorkspaceAttempt(
      developerInstructions,
      userPrompt,
      effort,
      workspacePath,
      "workspace-write",
      remediationModelTransportContract,
      (output) => output,
      signal,
    );
  }

  async runTriage(
    developerInstructions: string,
    userPrompt: string,
    workspacePath: string,
    semanticValidation: (value: TriageOutput) => TriageOutput,
    signal?: AbortSignal,
  ): Promise<TriageOutput> {
    let protocolFailures = 0;
    for (const effort of ["medium", "low"] as const) {
      try {
        const result = await this.runWorkspaceAttempt(
          developerInstructions,
          userPrompt,
          effort,
          workspacePath,
          "read-only",
          triageTransportContract,
          semanticValidation,
          signal,
        );
        return result.output;
      } catch (error) {
        if (isAborted(error)) throw new CodexAnalysisError("aborted");
        if (error instanceof CodexCleanupError) throw error;
        if (error instanceof CodexAnalysisError && error.code === "unsupported_protocol") protocolFailures += 1;
      }
    }
    if (protocolFailures === 2) throw new CodexAnalysisError("unsupported_protocol");
    throw new CodexAnalysisError("analysis_failed");
  }

  private async runWorkspaceAttempt<T>(
    developerInstructions: string,
    userPrompt: string,
    effort: RemediationEffort,
    workspacePath: string,
    access: WorkspaceAccess,
    transportContract: CodexTransportContract<T>,
    semanticValidation: (value: T) => T,
    signal?: AbortSignal,
  ): Promise<WorkspaceModelAttemptResult<T>> {
    throwIfAborted(signal);
    if (
      !isAbsolute(workspacePath)
      || developerInstructions.length === 0
      || userPrompt.length === 0
      || Buffer.byteLength(developerInstructions, "utf8") + Buffer.byteLength(userPrompt, "utf8") > this.options.maxPromptBytes
    ) throw new CodexAnalysisError("invalid_request");
    let schemaDocument: string;
    try {
      validateTransportJsonSchema(transportContract.jsonSchema);
      schemaDocument = JSON.stringify(transportContract.jsonSchema);
      if (Buffer.byteLength(schemaDocument, "utf8") > MAX_SCHEMA_BYTES) throw new Error("schema too large");
    } catch {
      throw new CodexAnalysisError("invalid_request");
    }
    const canonicalWorkspace = resolve(workspacePath);
    await validateDirectory(canonicalWorkspace);
    try {
      return await this.withTemporaryDirectory(async (root) => {
        const isolatedHome = await this.prepareCodexHome(root, developerInstructions, access);
        const schemaPath = join(root, "output-schema.json");
        await writeFile(schemaPath, schemaDocument, { encoding: "utf8", flag: "wx", mode: 0o600 });
        await this.verifyProtocol(canonicalWorkspace, isolatedHome, developerInstructions, access, signal);
        const result = await this.runProcess(
          canonicalWorkspace,
          isolatedHome,
          this.analysisArguments(schemaPath, effort, access),
          userPrompt,
          signal,
        );
        if (result.exitCode !== 0 || Buffer.byteLength(result.stdout, "utf8") > this.options.maxModelOutputBytes) {
          throw new CodexAnalysisError("analysis_failed");
        }
        const output = transportContract.decode(parseStrictJson(result.stdout));
        if (containsForbiddenPath(output, [canonicalWorkspace, root, isolatedHome, this.codexHome])) {
          throw new CodexAnalysisError("analysis_failed");
        }
        return {
          output: semanticValidation(output),
          forbiddenPaths: Object.freeze([canonicalWorkspace, root, isolatedHome, this.codexHome]),
        };
      });
    } catch (error) {
      if (isAborted(error)) throw new CodexAnalysisError("aborted");
      if (error instanceof CodexAnalysisError) throw error;
      throw new CodexAnalysisError("analysis_failed");
    }
  }

  private analysisArguments(schemaPath: string, effort: RemediationEffort, access: WorkspaceAccess): string[] {
    return [
      "--no-daemon",
      ...REMEDIATION_FEATURE_ARGUMENTS,
      "--ask-for-approval", "never",
      "exec",
      "--strict-config",
      "--model", MODEL,
      "--sandbox", access,
      "--skip-git-repo-check",
      "--ephemeral",
      "--ignore-rules",
      "--color", "never",
      "--output-schema", schemaPath,
      "-c", `model_reasoning_effort="${effort}"`,
      "-c", "mcp_servers={}",
      "-c", "shell_environment_policy.inherit=\"none\"",
      "-c", "shell_environment_policy.set.PATH=\"/usr/bin:/bin\"",
      "-",
    ];
  }

  private protocolArguments(): string[] {
    return [
      "--no-daemon",
      ...REMEDIATION_FEATURE_ARGUMENTS,
      "debug", "prompt-input",
      "-c", "mcp_servers={}",
      "-c", "shell_environment_policy.inherit=\"none\"",
      "-c", "shell_environment_policy.set.PATH=\"/usr/bin:/bin\"",
      PROTOCOL_USER_SENTINEL,
    ];
  }

  private strictConfigArguments(): string[] {
    return [
      "--no-daemon",
      ...REMEDIATION_FEATURE_ARGUMENTS,
      "app-server", "--strict-config", "--print-startup-config",
    ];
  }

  private async verifyProtocol(
    workspace: string,
    isolatedHome: string,
    developer: string,
    access: WorkspaceAccess,
    signal: AbortSignal | undefined,
  ): Promise<void> {
    const version = await this.runProcess(workspace, isolatedHome, ["--version"], undefined, signal);
    const rootHelp = await this.runProcess(workspace, isolatedHome, ["--help"], undefined, signal);
    const execHelp = await this.runProcess(workspace, isolatedHome, ["exec", "--help"], undefined, signal);
    const debugHelp = await this.runProcess(workspace, isolatedHome, ["debug", "--help"], undefined, signal);
    const appHelp = await this.runProcess(workspace, isolatedHome, ["app-server", "--help"], undefined, signal);
    if (
      version.exitCode !== 0
      || !VERSION.test(version.stdout.trimEnd())
      || rootHelp.exitCode !== 0
      || !rootHelp.stdout.includes("--no-daemon")
      || !rootHelp.stdout.includes("--ask-for-approval")
      || execHelp.exitCode !== 0
      || REQUIRED_EXEC_HELP.some((option) => !execHelp.stdout.includes(option))
      || debugHelp.exitCode !== 0
      || !debugHelp.stdout.includes("prompt-input")
      || appHelp.exitCode !== 0
      || !appHelp.stdout.includes("--strict-config")
      || !appHelp.stdout.includes("--print-startup-config")
    ) throw new CodexAnalysisError("unsupported_protocol");
    const strict = await this.runProcess(workspace, isolatedHome, this.strictConfigArguments(), undefined, signal);
    const prompt = await this.runProcess(workspace, isolatedHome, this.protocolArguments(), undefined, signal);
    if (
      strict.exitCode !== 0
      || prompt.exitCode !== 0
      || !nativePromptInputIsSafe(prompt.stdout, developer, PROTOCOL_USER_SENTINEL, access)
    ) throw new CodexAnalysisError("unsupported_protocol");
  }

  private async runProcess(
    cwd: string,
    isolatedHome: string,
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
          CODEX_HOME: isolatedHome,
          HOME: isolatedHome,
          LANG: "C.UTF-8",
          LC_ALL: "C.UTF-8",
          NO_COLOR: "1",
          PATH: this.environmentPath,
          TMPDIR: isolatedHome,
          XDG_CACHE_HOME: isolatedHome,
          XDG_CONFIG_HOME: isolatedHome,
          XDG_DATA_HOME: isolatedHome,
        },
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
  }

  private async prepareCodexHome(
    root: string,
    developerInstructions: string,
    access: WorkspaceAccess,
  ): Promise<string> {
    const isolatedHome = join(root, "codex-home");
    const catalogPath = join(root, "model-catalog.json");
    await mkdir(isolatedHome, { mode: 0o700 });
    await validateDirectory(isolatedHome);
    const source = join(this.codexHome, "auth.json");
    let info: Awaited<ReturnType<typeof lstat>> | undefined;
    try {
      info = await lstat(source);
    } catch (error) {
      if (!isMissingFile(error)) throw error;
    }
    if (info !== undefined) {
      const canonical = await realpath(source);
      if (!info.isFile() || info.isSymbolicLink() || info.size > MAX_AUTH_BYTES || dirname(canonical) !== this.codexHome) {
        throw new CodexAnalysisError("analysis_failed");
      }
      const authentication = await readFile(source);
      if (authentication.byteLength > MAX_AUTH_BYTES) throw new CodexAnalysisError("analysis_failed");
      await writeFile(join(isolatedHome, "auth.json"), authentication, { flag: "wx", mode: 0o600 });
    }
    const catalog = workspaceCatalog(access);
    if (Buffer.byteLength(catalog, "utf8") > MAX_MODEL_CATALOG_BYTES) throw new CodexAnalysisError("analysis_failed");
    await writeFile(catalogPath, catalog, { encoding: "utf8", flag: "wx", mode: 0o600 });
    await writeFile(
      join(isolatedHome, "config.toml"),
      workspaceConfig(developerInstructions, catalogPath, access),
      { encoding: "utf8", flag: "wx", mode: 0o600 },
    );
    return isolatedHome;
  }

  private async withTemporaryDirectory<T>(operation: (root: string) => Promise<T>): Promise<T> {
    let root: string | undefined;
    let markerCreated = false;
    let result: T | undefined;
    let failure: unknown;
    try {
      await validateDirectory(this.codexHome);
      await validateDirectory(this.temporaryRoot);
      await this.scavengeTemporaryDirectories();
      root = await mkdtemp(join(this.temporaryRoot, "oms-remediation-codex-"));
      await chmod(root, 0o700);
      await validateDirectory(root);
      await writeFile(
        join(root, TEMPORARY_MARKER),
        this.temporaryMarker(root),
        { encoding: "utf8", flag: "wx", mode: 0o600 },
      );
      markerCreated = true;
      result = await operation(root);
    } catch (error) {
      failure = error;
    }
    if (root !== undefined) {
      try {
        if (markerCreated) await this.removeOwnedTemporaryDirectory(root);
        else await rm(root, { recursive: true, force: true, maxRetries: 2 });
      } catch {
        failure = new CodexCleanupError();
      }
    }
    if (failure !== undefined) throw failure;
    return result as T;
  }

  private temporaryMarker(path: string): string {
    return JSON.stringify({ kind: "oh-my-scan-codex-remediation", version: 1, generation: basename(path) });
  }

  private async isOwnedTemporaryDirectory(path: string): Promise<boolean> {
    if (dirname(path) !== this.temporaryRoot || !TEMPORARY_NAME.test(basename(path))) return false;
    try {
      await validateDirectory(path);
      const markerPath = join(path, TEMPORARY_MARKER);
      const info = await lstat(markerPath);
      return info.isFile()
        && !info.isSymbolicLink()
        && info.nlink === 1
        && info.size <= 512
        && await readFile(markerPath, "utf8") === this.temporaryMarker(path);
    } catch {
      return false;
    }
  }

  private async removeOwnedTemporaryDirectory(path: string): Promise<void> {
    if (!await this.isOwnedTemporaryDirectory(path)) throw new CodexCleanupError();
    if (this.options.removeTemporaryDirectory === undefined) {
      await rm(path, { recursive: true, force: true, maxRetries: 2 });
    } else {
      await this.options.removeTemporaryDirectory(path);
    }
  }

  private async scavengeTemporaryDirectories(): Promise<void> {
    const entries = await readdir(this.temporaryRoot, { withFileTypes: true });
    entries.sort((left, right) => left.name < right.name ? -1 : left.name > right.name ? 1 : 0);
    for (const entry of entries) {
      if (!entry.isDirectory() || !TEMPORARY_NAME.test(entry.name)) continue;
      const path = join(this.temporaryRoot, entry.name);
      if (await this.isOwnedTemporaryDirectory(path)) await this.removeOwnedTemporaryDirectory(path);
    }
  }
}
