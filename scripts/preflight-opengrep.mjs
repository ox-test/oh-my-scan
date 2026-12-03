import { OpenGrepScannerAdapter } from "../dist/server/server/adapters/opengrep/opengrep-scanner-adapter.js";
import { OpenGrepScannerError } from "../dist/server/server/adapters/opengrep/errors.js";
import {
  fail,
  printResult,
  processRunner,
  releaseConfig,
} from "./release-script-helpers.mjs";

const scanner = new OpenGrepScannerAdapter({
  processRunner,
  executable: releaseConfig.opengrepExecutable,
  commandTimeoutMs: releaseConfig.opengrepCommandTimeoutMs,
  maxProcessInputBytes: releaseConfig.maxProcessInputBytes,
  maxProcessOutputBytes: releaseConfig.maxProcessOutputBytes,
  maxFindings: releaseConfig.maxFindings,
});

try {
  await scanner.verifyReadiness();
  printResult({ status: "ok", tool: "opengrep", proof: "version_and_bundled_rule_tests" });
} catch (error) {
  fail("opengrep", error instanceof OpenGrepScannerError ? error.code : "preflight_failed");
}
