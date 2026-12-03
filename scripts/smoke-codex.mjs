import { CodexSecurityModelAdapter } from "../dist/server/server/adapters/codex/analysis-adapters.js";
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
  // This check is deliberately repeated by the adapter immediately before the
  // live invocation. A successful standalone preflight is never an auth cache.
  await runner.verifyReadiness();
  await remediationRunner.verifyReadiness();
  const model = await new CodexSecurityModelAdapter(runner).analyze({
    repositorySource: [
      "FILE package.json",
      '{"name":"oh-my-scan-release-fixture","private":true,"type":"module"}',
      "",
      "FILE src/index.js",
      "export const message = 'release fixture';",
    ].join("\n"),
  });
  printResult({
    status: "ok",
    tool: "codex",
    model: releaseConfig.codexModel,
    proof: "schema_valid_security_model",
    domainCount: model.domains.length,
  });
} catch (error) {
  if (error instanceof CodexAnalysisError && error.code === "unsupported_protocol") {
    block("codex", error.code);
  } else {
    fail("codex", error instanceof CodexAnalysisError ? error.code : "smoke_failed");
  }
}
