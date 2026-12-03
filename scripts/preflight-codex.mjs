import { CodexJsonRunner } from "../dist/server/server/adapters/codex/codex-json-runner.js";
import { CodexRemediationRunner } from "../dist/server/server/adapters/codex/codex-remediation-runner.js";
import { CodexAnalysisError } from "../dist/server/server/adapters/codex/errors.js";
import {
  block,
  fail,
  printResult,
  processRunner,
  releaseConfig,
} from "./release-script-helpers.mjs";

const runner = new CodexJsonRunner({
  processRunner,
  executable: releaseConfig.codexExecutable,
  codexHome: releaseConfig.codexHome,
  commandTimeoutMs: releaseConfig.codexCommandTimeoutMs,
  maxProcessInputBytes: releaseConfig.maxProcessInputBytes,
  maxProcessOutputBytes: releaseConfig.maxProcessOutputBytes,
  maxPromptBytes: releaseConfig.maxPromptBytes,
  maxModelOutputBytes: releaseConfig.maxModelOutputBytes,
});
const remediationRunner = new CodexRemediationRunner({
  processRunner,
  executable: releaseConfig.codexExecutable,
  codexHome: releaseConfig.codexHome,
  commandTimeoutMs: releaseConfig.codexCommandTimeoutMs,
  maxProcessInputBytes: releaseConfig.maxProcessInputBytes,
  maxProcessOutputBytes: releaseConfig.maxProcessOutputBytes,
  maxPromptBytes: releaseConfig.maxPromptBytes,
  maxModelOutputBytes: releaseConfig.maxModelOutputBytes,
});

try {
  await runner.verifyReadiness();
  await remediationRunner.verifyReadiness();
  printResult({ status: "ok", tool: "codex", proof: "exact_zero_readonly_and_workspace_write_model_inputs" });
} catch (error) {
  if (error instanceof CodexAnalysisError && error.code === "unsupported_protocol") {
    block("codex", error.code);
  } else {
    fail("codex", error instanceof CodexAnalysisError ? error.code : "preflight_failed");
  }
}
