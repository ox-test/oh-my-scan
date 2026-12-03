#!/usr/bin/env node
import { readFileSync, readdirSync, writeFileSync, writeSync } from "node:fs";
import process from "node:process";

const args = process.argv.slice(2);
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

const parameter = (type, description) => ({ type, description });
const execCommand = () => ({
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
      prefix_rule: { type: "array", items: { type: "string" }, description: "Reusable approval prefix for `cmd`, only with `sandbox_permissions: \"require_escalated\"`; for example [\"git\", \"pull\"]." },
      sandbox_permissions: { type: "string", enum: ["use_default", "require_escalated"], description: "Per-command sandbox override. Defaults to `use_default`; use `require_escalated` for unsandboxed execution." },
      shell: parameter("string", "Shell binary to launch. Defaults to the user's default shell."),
      workdir: parameter("string", "Working directory for the command. Defaults to the turn cwd."),
      yield_time_ms: parameter("number", "Wait before yielding output. Defaults to 10000 ms; effective range is 250-30000 ms."),
    },
    required: ["cmd"],
    additionalProperties: false,
  },
});
const writeStdin = () => ({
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
});

function output(value) {
  writeSync(1, typeof value === "string" ? value : JSON.stringify(value));
}

if (args.length === 1 && args[0] === "--version") {
  output("codex-cli 0.172.0\n");
  process.exit(0);
}
if (args.length === 1 && args[0] === "--help") {
  output("Codex CLI --no-daemon --ask-for-approval\n");
  process.exit(0);
}
if (args.length === 2 && args[0] === "exec" && args[1] === "--help") {
  output("--model --sandbox --skip-git-repo-check --ephemeral --ignore-rules --output-schema --color --disable\n");
  process.exit(0);
}
if (args.length === 2 && args[0] === "debug" && args[1] === "--help") {
  output("prompt-input\n");
  process.exit(0);
}
if (args.length === 2 && args[0] === "app-server" && args[1] === "--help") {
  output("--strict-config --print-startup-config\n");
  process.exit(0);
}
if (args.includes("app-server") && args.includes("--print-startup-config")) {
  const config = readFileSync(`${process.env.CODEX_HOME}/config.toml`, "utf8");
  const encodedCatalogPath = /^model_catalog_json = (.+)$/mu.exec(config)?.[1];
  if (typeof encodedCatalogPath !== "string" || config.includes("disable_defaults")) process.exit(24);
  const catalog = JSON.parse(readFileSync(JSON.parse(encodedCatalogPath), "utf8"));
  const model = catalog.models?.[0];
  if (
    !["disabled", "unified_exec"].includes(model?.shell_type)
    || model?.base_instructions !== ""
    || ![null, "freeform"].includes(model?.apply_patch_tool_type)
  ) process.exit(24);
  output({ status: "ok" });
  process.exit(0);
}
if (args.includes("debug") && args.includes("prompt-input")) {
  const config = readFileSync(`${process.env.CODEX_HOME}/config.toml`, "utf8");
  const encoded = /^developer_instructions = (.+)$/mu.exec(config)?.[1];
  if (encoded === undefined) process.exit(25);
  const encodedCatalogPath = /^model_catalog_json = (.+)$/mu.exec(config)?.[1];
  const catalog = JSON.parse(readFileSync(JSON.parse(encodedCatalogPath), "utf8"));
  const native = catalog.models?.[0]?.shell_type === "unified_exec";
  const remediation = catalog.models?.[0]?.apply_patch_tool_type === "freeform";
  output([
    ...(native ? [{
      type: "additional_tools",
      id: "at_protocol_apply_patch",
      role: "developer",
      tools: [{
        type: "namespace",
        name: "functions",
        description: "",
        tools: [execCommand(), writeStdin(), ...(remediation ? [{
          type: "custom",
          name: "apply_patch",
          description: "The `apply_patch` tool can be used to edit files. This is a FREEFORM tool, so do not wrap the patch in JSON.",
          format: { type: "grammar", syntax: "lark", definition: APPLY_PATCH_GRAMMAR },
        }] : [])],
      }],
    }] : []),
    {
      type: "message",
      role: "developer",
      content: [{ type: "input_text", text: JSON.parse(encoded) }],
      id: "msg_protocol_developer",
      internal_chat_message_metadata_passthrough: native ? {
        turn_id: "auto-compact-0",
        create_time: 1_796_271_982.5,
        content_item_kinds: ["generic.developer_instructions"],
        content_item_metadata: [{ provenance: { type: "developer_instructions", from_additional_requirements: false } }],
      } : { turn_id: "protocol-probe" },
    },
    {
      type: "message",
      role: "user",
      content: [{ type: "input_text", text: native ? args.at(-1) : "OMS_CODEX_PROTOCOL_USER_2b641e" }],
      id: "msg_protocol_user",
      internal_chat_message_metadata_passthrough: native ? {
        turn_id: "auto-compact-0",
        create_time: 1_796_271_982.5,
        content_item_kinds: ["user.text"],
        content_item_metadata: [{ provenance: { type: "user" } }],
      } : { turn_id: "protocol-probe" },
    },
  ]);
  process.exit(0);
}

const config = readFileSync(`${process.env.CODEX_HOME}/config.toml`, "utf8");
const encodedCatalogPath = /^model_catalog_json = (.+)$/mu.exec(config)?.[1];
if (typeof encodedCatalogPath !== "string") process.exit(24);
const catalog = JSON.parse(readFileSync(JSON.parse(encodedCatalogPath), "utf8"));
const native = catalog.models?.[0]?.shell_type === "unified_exec";
const remediation = catalog.models?.[0]?.apply_patch_tool_type === "freeform";
const required = [
  "--no-daemon",
  "--strict-config",
  "--model",
  "gpt-6-luna",
  "--sandbox",
  remediation ? "workspace-write" : "read-only",
  "--ask-for-approval",
  "never",
  "--skip-git-repo-check",
  "--ephemeral",
  "--ignore-rules",
  "--output-schema",
  "--color",
  "never",
  "-",
];
if (args.indexOf("exec") < 1 || required.some((value) => !args.includes(value))) process.exit(20);
const schemaPath = args[args.indexOf("--output-schema") + 1];
if (schemaPath === undefined || JSON.parse(readFileSync(schemaPath, "utf8")).type !== "object") process.exit(21);
if (!native && readdirSync(process.cwd()).length !== 0) process.exit(22);
if (
  !config.includes("developer_instructions")
  || config.includes("disable_defaults")
  || !["disabled", "unified_exec"].includes(catalog.models?.[0]?.shell_type)
  || catalog.models?.[0]?.base_instructions !== ""
) process.exit(24);

const prompt = readFileSync(0, "utf8");
const enclosedJson = (tag) => {
  const match = new RegExp(`<${tag}>\\n([\\s\\S]*?)\\n</${tag}>`, "u").exec(prompt);
  if (match?.[1] === undefined) process.exit(26);
  return JSON.parse(match[1]);
};

const cases = new Map([
  ["src/critical-command-execution.js", { verdict: "TP", severity: "critical", findings: 3 }],
  ["src/high-command-execution.js", { verdict: "TP", severity: "high", findings: 2 }],
  ["src/high-direct-command-execution.js", { verdict: "TP", severity: "high", findings: 2 }],
  ["src/medium-command-execution.js", { verdict: "TP", severity: "medium", findings: 3 }],
  ["src/dynamic-evaluation.js", { verdict: "Uncertain", severity: "medium", findings: 1 }],
  ["src/false-positive-dynamic-evaluation.js", { verdict: "FP", severity: null, findings: 1 }],
]);

function sarifPrimaryLocation(finding) {
  const location = finding?.runs?.[0]?.results?.[0]?.locations?.[0]?.physicalLocation;
  const file = location?.artifactLocation?.uri;
  const line = location?.region?.startLine;
  if (typeof file !== "string" || !Number.isSafeInteger(line) || line < 1) process.exit(29);
  return { file, line };
}

function matrixCase(file, findingCount) {
  const matrix = cases.get(file);
  if (matrix === undefined || (findingCount !== undefined && matrix.findings !== findingCount)) process.exit(30);
  return { file, ...matrix };
}

if (prompt.startsWith("BUILD PROJECT SECURITY MODEL")) {
  output({
    domains: [{ name: "Runtime code and command execution", impactTags: ["code-execution"] }],
    applicableCwes: ["CWE-78", "CWE-95"],
    severityTaxonomy: {
      critical: "Attacker-controlled command execution across the privileged deployment boundary.",
      high: "Attacker-controlled command execution in the application process.",
      medium: "Constrained command execution through a fixed application operation.",
      low: "Limited security impact that requires strong additional prerequisites.",
      info: "Security hardening without demonstrated exploit impact.",
    },
    assessmentRules: [
      "Classify privileged command execution as critical.",
      "Classify direct or staged attacker-controlled shell execution as high.",
      "Classify command execution constrained to a fixed report operation as medium.",
      "Treat dynamic evaluation as conditional until its caller and input trust boundary are established.",
    ],
  });
  process.exit(0);
}

if (prompt.startsWith("TRIAGE ONE SECURITY ISSUE")) {
  const findings = enclosedJson("issue_findings_sarif");
  if (!Array.isArray(findings) || findings.length === 0) process.exit(30);
  const primaryLocations = findings.map(sarifPrimaryLocation);
  const matrix = matrixCase(primaryLocations[0].file, findings.length);
  if (primaryLocations.some(({ file }) => file !== matrix.file)) process.exit(30);
  const uniqueLocations = [...new Map(primaryLocations.map((location) => [`${location.file}\u0000${location.line}`, location])).values()];
  const relevantCodeLocations = uniqueLocations.map(({ file, line }) => ({
    file,
    line,
    explanation: "This scanner-reported location is present in the supplied source excerpt.",
  }));
  const evidence = matrix.verdict === "Uncertain" ? [] : uniqueLocations.map(({ file, line }) => ({
    file,
    line,
    explanation: matrix.verdict === "FP"
      ? "The supplied line evaluates a fixed constant rather than external input."
      : "The supplied line executes the command assembled from request-controlled data.",
  }));
  output({
    reachability: {
      verdict: matrix.verdict,
      confidence: matrix.verdict === "Uncertain" ? "low" : "high",
      rationale: matrix.verdict === "TP"
        ? `All ${findings.length} supplied findings show request-controlled data reaching a command execution sink.`
        : matrix.verdict === "FP"
          ? "The supplied source evaluates only a fixed constant and has no attacker-controlled input."
          : "The evaluation sink is present, but the supplied excerpts do not establish the expression's callers or trust boundary.",
      evidence,
      relevantCodeLocations,
      prerequisites: matrix.verdict === "TP"
        ? ["An attacker can control the referenced HTTP request field."]
        : matrix.verdict === "Uncertain"
          ? ["A caller passes attacker-controlled text as the expression argument."]
          : [],
      uncertaintyOrMissingContext: matrix.verdict === "Uncertain"
        ? "Caller and input-provenance context is not present in the supplied source excerpts."
        : null,
    },
    severity: matrix.severity === null ? null : {
      level: matrix.severity,
      confidence: matrix.verdict === "Uncertain" ? "medium" : "high",
      rationale: matrix.verdict === "Uncertain"
        ? "If untrusted input reaches eval, the project taxonomy classifies the conditional impact as medium."
        : `The project taxonomy maps this command-execution boundary to ${matrix.severity} severity.`,
      impact: matrix.verdict === "Uncertain"
        ? "If reachability is established, an attacker could execute JavaScript in the application process."
        : "An attacker could execute operating-system commands in the application process.",
      impactTags: ["code-execution"],
    },
  });
  process.exit(0);
}

if (prompt.startsWith("PERFORM A REVIEW-ONLY REMEDIATION")) {
  const finding = enclosedJson("finding_sarif");
  const primary = sarifPrimaryLocation(finding);
  const matrix = matrixCase(primary.file);
  if (matrix.verdict !== "TP" || primary.file !== matrix.file) process.exit(31);
  const path = `${process.cwd()}/${primary.file}`;
  const lines = readFileSync(path, "utf8").split("\n");
  const source = lines[primary.line - 1];
  if (typeof source !== "string" || !source.includes(".exec(")) process.exit(31);
  const indentation = /^\s*/u.exec(source)?.[0] ?? "";
  const replacement = `${indentation}throw new Error("Unsafe command execution blocked pending an allowlisted implementation");`;
  lines[primary.line - 1] = replacement;
  writeFileSync(path, lines.join("\n"), "utf8");
  output({
    outcome: "generated",
    remediationConfidence: "high",
    remediationExplanation: "The review-only proposal replaces the exact supplied shell execution sink with a fail-closed operation.",
    limitations: ["A reviewer must design and validate the intended allowlisted command operation before restoring this behavior."],
    whatChanged: "Replaced the scanner-reported shell execution call with a fail-closed error.",
    howThisAddressesIssue: "The proposed line no longer passes request-controlled text to a shell command execution sink.",
    validationRecommendations: ["Review the diff and add tests for the future allowlisted command implementation without applying this proposal automatically."],
    uncertaintyOrMissingContext: null,
    whyNotGenerated: null,
  });
  process.exit(0);
}

process.exit(28);
