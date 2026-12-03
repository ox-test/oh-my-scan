import { createHash } from "node:crypto";
import { copyFile, lstat, mkdir, readFile, readdir, rm } from "node:fs/promises";
import { dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const repositoryRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const sourceRoot = resolve(repositoryRoot, "rules/opengrep");
const destinationRoot = resolve(repositoryRoot, "dist/rules/opengrep");
const sha256Pattern = /^[0-9a-f]{64}$/u;

function safePath(value) {
  return typeof value === "string"
    && value.length > 0
    && value.length <= 512
    && !value.includes("\\")
    && !value.includes("%")
    && !value.startsWith("/")
    && !/^[A-Za-z]:/u.test(value)
    && value.split("/").every((segment) => segment !== "" && segment !== "." && segment !== "..");
}

function digest(value) {
  return createHash("sha256").update(value).digest("hex");
}

async function listFiles(root) {
  const pending = [{ absolute: root, path: "" }];
  const files = [];
  while (pending.length > 0) {
    const directory = pending.pop();
    const entries = await readdir(directory.absolute, { withFileTypes: true });
    for (const entry of entries) {
      const path = directory.path === "" ? entry.name : `${directory.path}/${entry.name}`;
      const absolute = resolve(directory.absolute, entry.name);
      if (entry.isSymbolicLink()) {
        throw new Error("OpenGrep asset symlinks are not allowed");
      }
      if (entry.isDirectory()) {
        pending.push({ absolute, path });
      } else if (entry.isFile() && safePath(path)) {
        files.push(path);
      } else {
        throw new Error("Invalid OpenGrep asset");
      }
    }
  }
  return files.sort();
}

const manifestBytes = await readFile(join(sourceRoot, "manifest.json"));
const manifest = JSON.parse(manifestBytes.toString("utf8"));
if (
  manifest === null
  || typeof manifest !== "object"
  || !Array.isArray(manifest.ruleFiles)
  || !Array.isArray(manifest.testFiles)
  || manifest.ignoreFile === null
  || typeof manifest.ignoreFile !== "object"
) {
  throw new Error("Invalid OpenGrep manifest");
}

const assets = [...manifest.ruleFiles, manifest.ignoreFile, manifest.postprocessorFile, ...manifest.testFiles];
const paths = assets.map((asset) => asset?.path);
if (
  assets.some((asset) => asset === null || typeof asset !== "object" || !safePath(asset.path) || !sha256Pattern.test(asset.sha256))
  || new Set(paths).size !== paths.length
) {
  throw new Error("Invalid OpenGrep manifest assets");
}

const sourceFiles = await listFiles(sourceRoot);
const expectedFiles = ["manifest.json", ...paths].sort();
if (sourceFiles.length !== expectedFiles.length || sourceFiles.some((value, index) => value !== expectedFiles[index])) {
  throw new Error("OpenGrep source assets do not match the manifest");
}

await rm(destinationRoot, { force: true, recursive: true });
await mkdir(destinationRoot, { recursive: true });
await copyFile(join(sourceRoot, "manifest.json"), join(destinationRoot, "manifest.json"));
for (const asset of assets) {
  const source = resolve(sourceRoot, ...asset.path.split("/"));
  const destination = resolve(destinationRoot, ...asset.path.split("/"));
  const sourceRelative = relative(sourceRoot, source);
  const destinationRelative = relative(destinationRoot, destination);
  if (
    sourceRelative.startsWith(`..${sep}`)
    || destinationRelative.startsWith(`..${sep}`)
    || (await lstat(source)).isSymbolicLink()
  ) {
    throw new Error("OpenGrep asset escaped its root");
  }
  const bytes = await readFile(source);
  if (digest(bytes) !== asset.sha256) {
    throw new Error("OpenGrep asset hash mismatch");
  }
  await mkdir(dirname(destination), { recursive: true });
  await copyFile(source, destination);
  if (digest(await readFile(destination)) !== asset.sha256) {
    throw new Error("Built OpenGrep asset hash mismatch");
  }
}

const destinationFiles = await listFiles(destinationRoot);
if (destinationFiles.length !== expectedFiles.length || destinationFiles.some((value, index) => value !== expectedFiles[index])) {
  throw new Error("Built OpenGrep assets do not match the manifest");
}
