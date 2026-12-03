import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  fail,
  printResult,
  releaseConfig,
  runTool,
  safeToolEnvironment,
} from "./release-script-helpers.mjs";

const temporaryRoot = await mkdtemp(join(tmpdir(), "oh-my-scan-git-smoke-"));
const repository = join(temporaryRoot, "repository");
const environment = safeToolEnvironment({
  GIT_CONFIG_GLOBAL: join(temporaryRoot, "empty-global-git-config"),
  GIT_CONFIG_NOSYSTEM: "1",
  GIT_TERMINAL_PROMPT: "0",
  HOME: temporaryRoot,
});

async function git(args) {
  const result = await runTool({
    executable: releaseConfig.gitExecutable,
    args,
    cwd: temporaryRoot,
    environment,
    timeoutMs: releaseConfig.gitCommandTimeoutMs,
  });
  if (result.exitCode !== 0) throw new Error("git smoke command failed");
  return result.stdout.trimEnd();
}

try {
  await git(["init", "--initial-branch=main", repository]);
  await git(["-C", repository, "config", "user.name", "OMS release smoke"]);
  await git(["-C", repository, "config", "user.email", "release-smoke@example.invalid"]);
  await writeFile(join(repository, "source.js"), "export const release = 1;\n", { flag: "wx" });
  await git(["-C", repository, "add", "--", "source.js"]);
  await git(["-C", repository, "commit", "--quiet", "-m", "first"]);
  const firstSha = await git(["-C", repository, "rev-parse", "HEAD^{commit}"]);
  await writeFile(join(repository, "source.js"), "export const release = 2;\n");
  await git(["-C", repository, "add", "--", "source.js"]);
  await git(["-C", repository, "commit", "--quiet", "-m", "second"]);
  const secondSha = await git(["-C", repository, "rev-parse", "HEAD^{commit}"]);
  const oldSource = await git(["-C", repository, "show", `${firstSha}:source.js`]);
  if (
    !/^[0-9a-f]{40}$/u.test(firstSha)
    || !/^[0-9a-f]{40}$/u.test(secondSha)
    || firstSha === secondSha
    || oldSource !== "export const release = 1;"
  ) {
    throw new Error("git exact-SHA smoke assertion failed");
  }
  printResult({ status: "ok", tool: "git", proof: "two_commits_and_exact_old_sha" });
} catch {
  fail("git", "smoke_failed");
} finally {
  await rm(temporaryRoot, { force: true, recursive: true });
}
