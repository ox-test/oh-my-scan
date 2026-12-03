import { delimiter, dirname, isAbsolute, resolve } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import { loadConfig } from "../dist/server/server/config.js";
import { NodeProcessRunner } from "../dist/server/server/process/process-runner.js";

export const repositoryRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
export const releaseConfig = loadConfig(process.env, repositoryRoot);
export const processRunner = new NodeProcessRunner();

export function executablePath() {
  const candidates = [
    dirname(process.execPath),
    ...(process.env.PATH ?? "").split(delimiter),
  ].filter((entry) => isAbsolute(entry)
    && entry.length <= 4_096
    && [...entry].every((character) => {
      const codePoint = character.codePointAt(0) ?? 0;
      return codePoint >= 32 && codePoint !== 127;
    }));
  return [...new Set(candidates)].slice(0, 128).join(delimiter);
}

export function safeToolEnvironment(additions = {}) {
  return {
    HOME: repositoryRoot,
    LANG: "C.UTF-8",
    LC_ALL: "C.UTF-8",
    NO_COLOR: "1",
    PATH: executablePath(),
    ...additions,
  };
}

export async function runTool({ executable, args, cwd, environment, timeoutMs }) {
  return processRunner.run({
    executable,
    args,
    cwd,
    environment,
    timeoutMs,
    maxInputBytes: releaseConfig.maxProcessInputBytes,
    maxOutputBytes: releaseConfig.maxProcessOutputBytes,
  });
}

export function printResult(result) {
  process.stdout.write(`${JSON.stringify(result)}\n`);
}

export function fail(tool, code = "failed") {
  process.stderr.write(`${JSON.stringify({ status: "failed", tool, code })}\n`);
  process.exitCode = 1;
}

export function block(tool, code) {
  process.stderr.write(`${JSON.stringify({ status: "blocked", tool, code })}\n`);
  process.exitCode = 1;
}
