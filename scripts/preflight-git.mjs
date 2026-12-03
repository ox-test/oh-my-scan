import {
  fail,
  printResult,
  releaseConfig,
  repositoryRoot,
  runTool,
  safeToolEnvironment,
} from "./release-script-helpers.mjs";

const versionPattern = /^git version (\d+)\.(\d+)\.(\d+)(?:[^\r\n]*)?\n?$/u;

try {
  const result = await runTool({
    executable: releaseConfig.gitExecutable,
    args: ["--version"],
    cwd: repositoryRoot,
    environment: safeToolEnvironment(),
    timeoutMs: releaseConfig.gitCommandTimeoutMs,
  });
  const match = versionPattern.exec(result.stdout);
  const supported = match !== null
    && (Number(match[1]) > 2 || (Number(match[1]) === 2 && Number(match[2]) >= 36));
  if (result.exitCode !== 0 || result.stderr !== "" || !supported) {
    fail("git", "unsupported_or_unavailable");
  } else {
    printResult({ status: "ok", tool: "git", version: `${match[1]}.${match[2]}.${match[3]}` });
  }
} catch {
  fail("git", "unsupported_or_unavailable");
}
