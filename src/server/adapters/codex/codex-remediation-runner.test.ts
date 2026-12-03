import { chmod, mkdir, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import type { ProcessRequest, ProcessResult, ProcessRunnerPort } from "../../ports.js";
import { CodexRemediationRunner } from "./codex-remediation-runner.js";
import { DISABLED_CODEX_FEATURES } from "./codex-json-runner.js";
import { CodexAnalysisError } from "./errors.js";

const temporary: string[] = [];
const success = (stdout: string): ProcessResult => ({ exitCode: 0, stdout, stderr: "" });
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

function message(role: "developer" | "user", text: string, id: string) {
  const developer = role === "developer";
  return {
    type: "message",
    id,
    role,
    content: [{ type: "input_text", text }],
    internal_chat_message_metadata_passthrough: {
      turn_id: "auto-compact-0",
      create_time: 1_796_271_982.5,
      content_item_kinds: [developer ? "generic.developer_instructions" : "user.text"],
      content_item_metadata: [{
        provenance: developer
          ? { type: "developer_instructions", from_additional_requirements: false }
          : { type: "user" },
      }],
    },
  };
}

const parameter = (type: "string" | "number" | "boolean", description: string) => ({ type, description });

function execCommandDescriptor() {
  return {
    type: "function",
    name: "exec_command",
    description: "Runs a command in a PTY, returning output or a session ID for ongoing interaction.",
    strict: false,
    parameters: {
      type: "object",
      properties: {
        cmd: parameter("string", "Shell command to execute."),
        justification: parameter("string", "User-facing approval question for `require_escalated`; omit otherwise."),
        login: parameter("boolean", "Request login-shell startup. Omit to inherit."),
        max_output_tokens: parameter("number", "Output token budget. Defaults to 10000 tokens; larger requests may be capped by policy."),
        prefix_rule: {
          type: "array",
          items: { type: "string" },
          description: "Reusable approval prefix for `cmd`, only with `sandbox_permissions: \"require_escalated\"`; for example [\"git\", \"pull\"].",
        },
        sandbox_permissions: {
          type: "string",
          enum: ["use_default", "require_escalated"],
          description: "Per-command sandbox override. Defaults to `use_default`; use `require_escalated` for unsandboxed execution.",
        },
        shell: parameter("string", "Shell binary to launch. Defaults to the user's default shell."),
        workdir: parameter("string", "Working directory for the command. Defaults to the turn cwd."),
        yield_time_ms: parameter("number", "Wait before yielding output. Defaults to 10000 ms; effective range is 250-30000 ms."),
      },
      required: ["cmd"],
      additionalProperties: false,
    },
  };
}

function writeStdinDescriptor() {
  return {
    type: "function",
    name: "write_stdin",
    description: "Writes characters to an existing unified exec session and returns recent output.",
    strict: false,
    parameters: {
      type: "object",
      properties: {
        chars: parameter("string", "Bytes to write to stdin. Defaults to empty, which polls without writing."),
        max_output_tokens: parameter("number", "Output token budget. Defaults to 10000 tokens; larger requests may be capped by policy."),
        session_id: parameter("number", "Identifier of the running unified exec session."),
        yield_time_ms: parameter("number", "Wait before yielding output. Non-empty writes default to 250 ms and cap at 30000 ms; empty polls wait 5000-300000 ms by default."),
      },
      required: ["session_id"],
      additionalProperties: false,
    },
  };
}

function nativeEvidence(
  developer: string,
  user: string,
  includeApplyPatch: boolean,
  extraTools: unknown[] = [],
) {
  return JSON.stringify([
    {
      type: "additional_tools",
      id: "at_protocol",
      role: "developer",
      tools: [{
        type: "namespace",
        name: "functions",
        description: "",
        tools: [
          execCommandDescriptor(),
          writeStdinDescriptor(),
          ...(includeApplyPatch ? [{
            type: "custom",
            name: "apply_patch",
            description: "The `apply_patch` tool can be used to edit files. This is a FREEFORM tool, so do not wrap the patch in JSON.",
            format: { type: "grammar", syntax: "lark", definition: APPLY_PATCH_GRAMMAR },
          }] : []),
          ...extraTools,
        ],
      }],
    },
    message("developer", developer, "msg_developer"),
    message("user", user, "msg_user"),
  ]);
}

const generatedWire = {
  outcome: "generated",
  remediationConfidence: "high",
  remediationExplanation: "The exact sink was replaced.",
  limitations: [],
  whatChanged: "Replaced dynamic evaluation.",
  howThisAddressesIssue: "Input is no longer evaluated.",
  validationRecommendations: ["Review the parser allowlist."],
  uncertaintyOrMissingContext: null,
  whyNotGenerated: null,
};

const triageWire = {
  reachability: {
    verdict: "TP",
    confidence: "high",
    rationale: "The vulnerable behavior is reachable.",
    evidence: [{ file: "src.js", line: 1, explanation: "The sink is reachable." }],
    relevantCodeLocations: [{ file: "src.js", line: 1, explanation: "The sink is here." }],
    prerequisites: [],
    uncertaintyOrMissingContext: null,
  },
  severity: {
    level: "high",
    confidence: "high",
    rationale: "The impact is substantial.",
    impact: "Integrity impact.",
    impactTags: ["integrity"],
  },
};

class ControlledCodex implements ProcessRunnerPort {
  readonly requests: ProcessRequest[] = [];
  configText: string | undefined;
  catalog: { models: Record<string, unknown>[] } | undefined;

  constructor(
    private readonly extraTools: unknown[] = [],
    private readonly analysisOutputs: unknown[] = [generatedWire],
  ) {}

  async run(request: ProcessRequest): Promise<ProcessResult> {
    this.requests.push(request);
    if (request.args.length === 1 && request.args[0] === "--version") return success("codex-cli 0.172.0\n");
    if (request.args.length === 1 && request.args[0] === "--help") return success("--no-daemon --ask-for-approval");
    if (request.args[0] === "exec" && request.args[1] === "--help") {
      return success("--model --sandbox --skip-git-repo-check --ephemeral --ignore-rules --output-schema --color --disable");
    }
    if (request.args[0] === "debug" && request.args[1] === "--help") return success("prompt-input");
    if (request.args[0] === "app-server" && request.args[1] === "--help") {
      return success("--strict-config --print-startup-config");
    }
    if (request.args.includes("app-server") && request.args.includes("--print-startup-config")) return success("{}");
    if (request.args.includes("debug") && request.args.includes("prompt-input")) {
      const config = await readFile(join(request.environment.CODEX_HOME ?? "", "config.toml"), "utf8");
      const encoded = /^developer_instructions = (.+)$/mu.exec(config)?.[1];
      if (encoded === undefined) throw new Error("missing developer prompt");
      const readOnly = config.includes('sandbox_mode = "read-only"');
      return success(nativeEvidence(
        JSON.parse(encoded) as string,
        request.args.at(-1) ?? "",
        !readOnly,
        this.extraTools,
      ));
    }
    if (request.args.includes("--output-schema")) {
      this.configText = await readFile(join(request.environment.CODEX_HOME ?? "", "config.toml"), "utf8");
      const catalogPath = JSON.parse(/^model_catalog_json = (.+)$/mu.exec(this.configText)?.[1] ?? '""') as string;
      this.catalog = JSON.parse(await readFile(catalogPath, "utf8")) as { models: Record<string, unknown>[] };
      if (request.args.includes("workspace-write")) {
        await writeFile(join(request.cwd, "src.js"), "safeEvaluate(input);\n", "utf8");
      }
      const output = this.analysisOutputs.shift();
      if (output === undefined) throw new Error("unexpected analysis request");
      return success(JSON.stringify(output));
    }
    throw new Error(`unexpected request: ${request.args.join(" ")}`);
  }
}

async function fixture(runner: ProcessRunnerPort, removeTemporaryDirectory?: (path: string) => Promise<void>) {
  const root = await mkdtemp(join(tmpdir(), "oms-remediation-runner-test-"));
  temporary.push(root);
  const codexHome = join(root, "source-home");
  const temporaryRoot = join(root, "temporary");
  const workspace = join(root, "workspace");
  await mkdir(codexHome);
  await mkdir(temporaryRoot);
  await mkdir(workspace);
  await chmod(workspace, 0o700);
  await writeFile(join(workspace, "src.js"), "eval(input);\n", "utf8");
  return {
    root,
    codexHome,
    temporaryRoot,
    workspace,
    instance: new CodexRemediationRunner({
      processRunner: runner,
      executable: "/opt/tools/codex",
      codexHome,
      commandTimeoutMs: 60_000,
      maxProcessInputBytes: 1_000_000,
      maxProcessOutputBytes: 1_000_000,
      maxPromptBytes: 1_000_000,
      maxModelOutputBytes: 500_000,
      temporaryRoot,
      removeTemporaryDirectory,
    }),
  };
}

afterEach(async () => {
  await Promise.all(temporary.splice(0).map((path) => rm(path, { recursive: true, force: true })));
});

describe("CodexRemediationRunner", () => {
  it("pins the native workspace-write protocol and keeps the real prompt off argv", async () => {
    const controlled = new ControlledCodex();
    const { instance, workspace, temporaryRoot } = await fixture(controlled);
    const developer = "developer remediation instructions";
    const user = "private SARIF and source prompt";
    await expect(instance.runAttempt(developer, user, "medium", workspace)).resolves.toMatchObject({
      output: { outcome: "generated" },
      forbiddenPaths: expect.arrayContaining([workspace]),
    });
    const analysis = controlled.requests.find(({ args }) => args.includes("--output-schema"));
    expect(analysis?.stdin).toBe(user);
    expect(controlled.requests.every(({ args }) => !args.includes(user))).toBe(true);
    expect(analysis?.args).toContain("workspace-write");
    expect(analysis?.environment).toMatchObject({ HOME: expect.not.stringMatching(workspace), TMPDIR: expect.any(String) });
    for (const feature of DISABLED_CODEX_FEATURES) {
      if (feature === "shell_tool" || feature === "unified_exec") {
        expect(analysis?.args).toContain(feature);
        expect(analysis?.args[analysis.args.indexOf(feature) - 1]).toBe("--enable");
      } else {
        expect(analysis?.args).toContain(feature);
        expect(analysis?.args[analysis.args.indexOf(feature) - 1]).toBe("--disable");
      }
    }

    const probe = controlled.requests.find(({ args }) => args.includes("prompt-input"));
    expect(probe?.args.at(-1)).toBe("OMS_CODEX_REMEDIATION_PROTOCOL_USER_7431ac");
    const configText = controlled.configText ?? "";
    expect(configText).toContain('sandbox_mode = "workspace-write"');
    expect(configText).toContain("network_access = false");
    expect(configText).toContain("writable_roots = []");
    expect(configText).toContain("exclude_tmpdir_env_var = true");
    expect(configText).toContain("exclude_slash_tmp = true");
    expect(analysis?.args).toContain("shell_environment_policy.set.PATH=\"/usr/bin:/bin\"");
    expect(controlled.catalog?.models[0]).toMatchObject({ shell_type: "unified_exec", apply_patch_tool_type: "freeform", tool_mode: "direct" });
    expect(await readdir(temporaryRoot)).toEqual([]);
  });

  it("uses the exact two-tool native protocol and literal read-only sandbox for triage", async () => {
    const controlled = new ControlledCodex([], [triageWire]);
    const { instance, workspace } = await fixture(controlled);
    const before = await readFile(join(workspace, "src.js"), "utf8");
    await expect(instance.runTriage(
      "developer triage instructions",
      "private triage prompt",
      workspace,
      (output) => output,
    )).resolves.toMatchObject({ reachability: { verdict: "TP" } });
    const analysis = controlled.requests.find(({ args }) => args.includes("--output-schema"));
    expect(analysis?.args).toContain("read-only");
    expect(analysis?.args).not.toContain("workspace-write");
    expect(analysis?.cwd).toBe(workspace);
    expect(await readFile(join(workspace, "src.js"), "utf8")).toBe(before);
    expect(controlled.catalog?.models[0]).toMatchObject({
      shell_type: "unified_exec",
      apply_patch_tool_type: null,
      tool_mode: "direct",
    });
  });

  it("fails closed when prompt introspection exposes any second tool", async () => {
    const controlled = new ControlledCodex([{ type: "function", name: "view_image" }]);
    const { instance, workspace } = await fixture(controlled);
    await expect(instance.runAttempt("developer", "user", "low", workspace)).rejects.toMatchObject({ code: "unsupported_protocol" });
    expect(controlled.requests.some(({ args }) => args.includes("--output-schema"))).toBe(false);
  });

  it.each([
    ["success", new ControlledCodex()],
    ["protocol failure", new ControlledCodex([{ type: "function", name: "view_image" }])],
  ])("surfaces temporary-home cleanup failure after %s", async (_name, controlled) => {
    const { instance, workspace } = await fixture(controlled, async () => {
      throw new Error("private cleanup path");
    });
    const failure = await instance.runAttempt("developer", "user", "medium", workspace).catch((error: unknown) => error);
    expect(failure).toBeInstanceOf(CodexAnalysisError);
    expect(failure).toMatchObject({ code: "analysis_failed" });
    expect(String(failure)).not.toContain("private cleanup path");
  });

  it("best-effort scavenges an intact marker-owned temporary home after a prior cleanup failure", async () => {
    const firstControlled = new ControlledCodex();
    const fixtureState = await fixture(firstControlled, async () => {
      throw new Error("cleanup failed");
    });
    await expect(fixtureState.instance.runAttempt("developer", "user", "medium", fixtureState.workspace))
      .rejects.toMatchObject({ code: "analysis_failed" });
    expect(await readdir(fixtureState.temporaryRoot)).toHaveLength(1);

    const recovered = new CodexRemediationRunner({
      processRunner: new ControlledCodex(),
      executable: "/opt/tools/codex",
      codexHome: fixtureState.codexHome,
      commandTimeoutMs: 60_000,
      maxProcessInputBytes: 1_000_000,
      maxProcessOutputBytes: 1_000_000,
      maxPromptBytes: 1_000_000,
      maxModelOutputBytes: 500_000,
      temporaryRoot: fixtureState.temporaryRoot,
    });
    await expect(recovered.runAttempt("developer", "user", "low", fixtureState.workspace))
      .resolves.toMatchObject({ output: { outcome: "generated" } });
    expect(await readdir(fixtureState.temporaryRoot)).toEqual([]);
  });
});
