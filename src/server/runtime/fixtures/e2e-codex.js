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

function sarifPrimaryLocation(finding) {
  const physical = finding?.runs?.[0]?.results?.[0]?.locations?.[0]?.physicalLocation;
  const file = physical?.artifactLocation?.uri;
  const line = physical?.region?.startLine;
  if (typeof file !== "string" || !Number.isSafeInteger(line) || line < 1) process.exit(29);
  return { file, line };
}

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

if (prompt.startsWith("BUILD PROJECT SECURITY MODEL")) {
  output({
    domains: [{ name: "Expression execution", impactTags: ["code-execution"] }],
    applicableCwes: ["CWE-95"],
    severityTaxonomy: {
      critical: "Arbitrary code execution across a critical trust boundary.",
      high: "Substantial integrity or confidentiality impact.",
      medium: "Material but constrained security impact.",
      low: "Limited impact with strong prerequisites.",
      info: "Security hardening without demonstrated impact.",
    },
    assessmentRules: ["Treat attacker-controlled expression evaluation as high severity."],
  });
  process.exit(0);
}

if (prompt.startsWith("TRIAGE ONE SECURITY ISSUE")) {
  const findings = enclosedJson("issue_findings_sarif");
  const marker = findings.map((finding) => finding.marker).join("|");
  const location = sarifPrimaryLocation(findings[0]);
  const verdict = marker.includes("fp-") ? "FP" : marker.includes("uncertain-") ? "Uncertain" : "TP";
  output({
    reachability: {
      verdict,
      confidence: verdict === "Uncertain" ? "low" : "high",
      rationale: verdict === "FP" ? "The supplied fixture establishes a non-reachable case." : "The supplied source supports the fixture classification.",
      evidence: verdict === "Uncertain" ? [] : [{ file: location.file, line: location.line, explanation: "The exact supplied source line supports this result." }],
      relevantCodeLocations: [{ file: location.file, line: location.line, explanation: "This is the scanner-reported location." }],
      prerequisites: verdict === "FP" ? [] : ["An attacker controls the expression value."],
      uncertaintyOrMissingContext: verdict === "Uncertain" ? "The fixture intentionally omits runtime call-site context." : null,
    },
    severity: verdict === "FP" ? null : {
      level: "high",
      confidence: "high",
      rationale: "The project taxonomy treats attacker-controlled evaluation as high severity.",
      impact: "An attacker could execute code in the application process.",
      impactTags: ["code-execution"],
    },
  });
  process.exit(0);
}

if (prompt.startsWith("PERFORM A REVIEW-ONLY REMEDIATION")) {
  const finding = enclosedJson("finding_sarif");
  const primary = sarifPrimaryLocation(finding);
  const path = `${process.cwd()}/${primary.file}`;
  const lines = readFileSync(path, "utf8").split("\n");
  const source = lines[primary.line - 1];
  if (typeof source !== "string") process.exit(27);
  lines[primary.line - 1] = `${source} // REVIEW_ONLY_${String(finding.marker).replaceAll(/[^a-z0-9-]/giu, "_")}`;
  writeFileSync(path, lines.join("\n"), "utf8");
  output({
    outcome: "generated",
    remediationConfidence: "medium",
    remediationExplanation: "This is a deterministic review-only fixture proposal.",
    limitations: ["A reviewer must validate the proposal."],
    whatChanged: "Added a visible review-only marker to the reported line.",
    howThisAddressesIssue: "The fixture demonstrates a grounded proposal without applying it.",
    validationRecommendations: ["Review the proposed diff without applying it."],
    uncertaintyOrMissingContext: null,
    whyNotGenerated: null,
  });
  process.exit(0);
}

process.exit(28);
