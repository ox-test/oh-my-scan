import { readFile, realpath, rm } from "node:fs/promises";
import { basename, dirname, join, parse, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const PROJECT_NAME = "oh-my-scan";
const DIST_DIRECTORY = "dist";

const scriptDirectory = dirname(fileURLToPath(import.meta.url));
const projectRoot = await realpath(resolve(scriptDirectory, ".."));
const packageJson = JSON.parse(await readFile(join(projectRoot, "package.json"), "utf8"));
const distTarget = resolve(projectRoot, DIST_DIRECTORY);

if (
  packageJson?.name !== PROJECT_NAME
  || projectRoot === parse(projectRoot).root
  || basename(distTarget) !== DIST_DIRECTORY
  || relative(projectRoot, distTarget) !== DIST_DIRECTORY
) {
  throw new Error("Refusing to clean an unvalidated build-output path");
}

await rm(distTarget, { recursive: true, force: true, maxRetries: 3 });
