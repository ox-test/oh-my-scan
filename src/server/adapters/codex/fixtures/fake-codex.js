#!/usr/bin/env node
import { readFileSync, readdirSync, writeSync } from "node:fs";

const args = process.argv.slice(2);
if (args.length === 1 && args[0] === "--version") {
  writeSync(1, "codex-cli 0.172.0\n");
  process.exit(0);
}
if (args.length === 1 && args[0] === "--help") {
  writeSync(1, "Codex CLI --no-daemon --ask-for-approval\n");
  process.exit(0);
}
if (args.length === 2 && args[0] === "exec" && args[1] === "--help") {
  writeSync(1, "--model --sandbox --skip-git-repo-check --ephemeral --ignore-rules --output-schema --color --disable\n");
  process.exit(0);
}
if (args.length === 2 && args[0] === "debug" && args[1] === "--help") {
  writeSync(1, "prompt-input\n");
  process.exit(0);
}
if (args.length === 2 && args[0] === "app-server" && args[1] === "--help") {
  writeSync(1, "--strict-config --print-startup-config\n");
  process.exit(0);
}
if (args.includes("app-server") && args.includes("--print-startup-config")) {
  const config = readFileSync(`${process.env.CODEX_HOME}/config.toml`, "utf8");
  const encodedCatalogPath = /^model_catalog_json = (.+)$/mu.exec(config)?.[1];
  if (typeof encodedCatalogPath !== "string" || config.includes("disable_defaults")) process.exit(24);
  const catalog = JSON.parse(readFileSync(JSON.parse(encodedCatalogPath), "utf8"));
  if (catalog.models?.[0]?.shell_type !== "disabled" || catalog.models?.[0]?.base_instructions !== "") process.exit(24);
  writeSync(1, '{"status":"ok"}\n');
  process.exit(0);
}
if (args.includes("debug") && args.includes("prompt-input")) {
  const config = readFileSync(`${process.env.CODEX_HOME}/config.toml`, "utf8");
  const encodedDeveloperInstructions = /^developer_instructions = (.+)$/mu.exec(config)?.[1];
  if (typeof encodedDeveloperInstructions !== "string") process.exit(25);
  const developerInstructions = JSON.parse(encodedDeveloperInstructions);
  writeSync(1, JSON.stringify([
    {
      type: "message",
      role: "developer",
      content: [{ type: "input_text", text: developerInstructions }],
      id: "msg_protocol_developer",
      internal_chat_message_metadata_passthrough: { turn_id: "protocol-probe" },
    },
    {
      type: "message",
      role: "user",
      content: [{ type: "input_text", text: "OMS_CODEX_PROTOCOL_USER_2b641e" }],
      id: "msg_protocol_user",
      internal_chat_message_metadata_passthrough: { turn_id: "protocol-probe" },
    },
  ]));
  process.exit(0);
}

const execIndex = args.indexOf("exec");
const required = [
  "--no-daemon",
  "--strict-config",
  "--model",
  "gpt-6-luna",
  "--sandbox",
  "read-only",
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
if (execIndex < 1 || required.some((value) => !args.includes(value))) process.exit(20);
const schemaIndex = args.indexOf("--output-schema");
const schemaPath = args[schemaIndex + 1];
if (typeof schemaPath !== "string" || JSON.parse(readFileSync(schemaPath, "utf8")).type !== "object") process.exit(21);
if (readdirSync(process.cwd()).length !== 0) process.exit(22);
const config = readFileSync(`${process.env.CODEX_HOME}/config.toml`, "utf8");
const encodedCatalogPath = /^model_catalog_json = (.+)$/mu.exec(config)?.[1];
if (typeof encodedCatalogPath !== "string") process.exit(24);
const catalog = JSON.parse(readFileSync(JSON.parse(encodedCatalogPath), "utf8"));
if (
  !config.includes("developer_instructions")
  || config.includes("disable_defaults")
  || config.includes("web_search_request")
  || catalog.models?.[0]?.shell_type !== "disabled"
  || catalog.models?.[0]?.base_instructions !== ""
) process.exit(24);
const prompt = readFileSync(0, "utf8");
const effortArgument = args.find((value) => value.startsWith("model_reasoning_effort=")) ?? "";
const effort = effortArgument.includes("low") ? "low" : "medium";
if (prompt.includes("FAKE_DOUBLE_FAILURE") || (prompt.includes("FAKE_MEDIUM_FAILURE") && effort === "medium")) {
  process.stderr.write("simulated failure with /private/path and prompt data\n");
  process.exit(23);
}
const response = JSON.stringify({
  domains: [{ name: "Runtime", impactTags: ["execution"] }],
  applicableCwes: ["CWE-95"],
  severityTaxonomy: {
    critical: "critical",
    high: "high",
    medium: "medium",
    low: "low",
    info: "info",
  },
  assessmentRules: [effort],
});
writeSync(1, response);
await new Promise((resolve) => {
  setTimeout(resolve, 100);
});
