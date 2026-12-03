import { createHash } from "node:crypto";
import { lstat, readdir, readFile, realpath } from "node:fs/promises";
import { dirname, extname, join, relative, resolve, sep } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const repositoryRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const distributionRoot = join(repositoryRoot, "dist");
const maximumFiles = 1_000;
const maximumFileBytes = 10_000_000;
const maximumTotalBytes = 100_000_000;
const allowedTopLevel = new Set(["client", "rules", "server"]);
const forbiddenArtifactExtensions = new Set([
  ".db", ".env", ".log", ".sqlite", ".sqlite-shm", ".sqlite-wal", ".ts", ".tsx",
]);
const forbiddenRuntimeName = /(?:^|\/)(?:auth\.json|config\.toml|events?|logs?|prompts?|sessions?|source-checkouts?|tmp|workspaces?)(?:\/|$)/iu;
const secretPatterns = [
  /-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----/u,
  /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/u,
  /\bgh[pousr]_[A-Za-z0-9]{30,}\b/u,
];

function fail() {
  process.stderr.write(`${JSON.stringify({ status: "failed", check: "release_artifacts" })}\n`);
  process.exitCode = 1;
}

function safeRelativePath(root, path) {
  const value = relative(root, path).split(sep).join("/");
  return value !== ""
    && !value.startsWith("../")
    && !value.startsWith("/")
    && !value.split("/").some((segment) => segment === "" || segment === "." || segment === "..");
}

async function walk(root, directory = root, output = []) {
  const entries = await readdir(directory, { withFileTypes: true });
  for (const entry of entries) {
    const path = join(directory, entry.name);
    const info = await lstat(path);
    if (info.isSymbolicLink()) throw new Error("artifact symlink");
    if (info.isDirectory()) {
      await walk(root, path, output);
      continue;
    }
    if (!info.isFile() || !safeRelativePath(root, path)) throw new Error("invalid artifact entry");
    output.push({ path, relativePath: relative(root, path).split(sep).join("/"), size: info.size });
    if (output.length > maximumFiles) throw new Error("artifact file limit");
  }
  return output;
}

function sha256(value) {
  return createHash("sha256").update(value).digest("hex");
}

try {
  const rootInfo = await lstat(distributionRoot);
  if (!rootInfo.isDirectory() || rootInfo.isSymbolicLink() || await realpath(distributionRoot) !== distributionRoot) {
    throw new Error("invalid dist root");
  }

  const topLevelEntries = await readdir(distributionRoot, { withFileTypes: true });
  if (
    topLevelEntries.length !== allowedTopLevel.size
    || topLevelEntries.some((entry) => !entry.isDirectory() || !allowedTopLevel.has(entry.name))
  ) {
    throw new Error("unexpected top-level artifact");
  }

  const files = await walk(distributionRoot);
  const fileNames = new Set(files.map(({ relativePath }) => relativePath));
  if (!fileNames.has("client/index.html") || !fileNames.has("server/server/index.js")) {
    throw new Error("required artifact missing");
  }

  let totalBytes = 0;
  for (const file of files) {
    totalBytes += file.size;
    if (file.size > maximumFileBytes || totalBytes > maximumTotalBytes) throw new Error("artifact size limit");
    const extension = file.relativePath.endsWith(".js.map")
      ? ".js.map"
      : file.relativePath.endsWith(".d.ts")
        ? ".d.ts"
        : extname(file.relativePath);
    if (forbiddenArtifactExtensions.has(extension)) throw new Error("source or state artifact");
    if (file.relativePath.includes("test-project") || forbiddenRuntimeName.test(file.relativePath)) {
      throw new Error("runtime data artifact");
    }
    if (file.relativePath.startsWith("client/") && ![".html", ".js", ".css"].includes(extension)) {
      throw new Error("unexpected client artifact");
    }
    if (file.relativePath.startsWith("server/") && ![".js", ".js.map", ".d.ts"].includes(extension)) {
      throw new Error("unexpected server artifact");
    }

    const value = await readFile(file.path);
    const text = value.toString("utf8");
    if (text.includes("\u0000") || secretPatterns.some((pattern) => pattern.test(text))) {
      throw new Error("credential-like artifact content");
    }
    if (text.includes(repositoryRoot) || text.includes("/home/nlugovskoi/")) {
      throw new Error("local path in artifact");
    }
    if (extension === ".js.map") {
      const sourceMap = JSON.parse(text);
      if (
        typeof sourceMap !== "object"
        || sourceMap === null
        || "sourcesContent" in sourceMap
        || !Array.isArray(sourceMap.sources)
        || sourceMap.sources.some((source) => typeof source !== "string"
          || source.startsWith("/")
          || source.includes("\\")
          || [...source].some((character) => (character.codePointAt(0) ?? 0) < 32))
      ) {
        throw new Error("unsafe source map");
      }
    }
  }

  const sourceFiles = await walk(join(repositoryRoot, "src"));
  const expectedServerFiles = new Set();
  for (const source of sourceFiles) {
    if (
      !/^(?:server|shared)\/.+\.ts$/u.test(source.relativePath)
      || source.relativePath.endsWith(".test.ts")
      || source.relativePath.endsWith(".test.tsx")
    ) {
      continue;
    }
    const base = `server/${source.relativePath.slice(0, -3)}`;
    expectedServerFiles.add(`${base}.js`);
    expectedServerFiles.add(`${base}.d.ts`);
    expectedServerFiles.add(`${base}.js.map`);
  }
  const builtServerFiles = [...fileNames].filter((path) => path.startsWith("server/"));
  if (
    builtServerFiles.length !== expectedServerFiles.size
    || builtServerFiles.some((path) => !expectedServerFiles.has(path))
    || [...expectedServerFiles].some((path) => !fileNames.has(path))
  ) {
    throw new Error("stale or missing server artifact");
  }

  const sourceRules = join(repositoryRoot, "rules", "opengrep");
  const builtRules = join(distributionRoot, "rules", "opengrep");
  const ruleFiles = await walk(sourceRules);
  const builtRuleFiles = await walk(builtRules);
  const manifestValue = await readFile(join(sourceRules, "manifest.json"));
  const manifest = JSON.parse(manifestValue.toString("utf8"));
  const declaredRules = [
    ...(manifest.ruleFiles ?? []),
    manifest.ignoreFile,
    manifest.postprocessorFile,
    ...(manifest.testFiles ?? []),
  ];
  const expectedRulePaths = new Set(["manifest.json", ...declaredRules.map((entry) => entry?.path)]);
  if (
    [...expectedRulePaths].some((path) => typeof path !== "string" || !safeRelativePath(sourceRules, join(sourceRules, path)))
    || ruleFiles.length !== expectedRulePaths.size
    || builtRuleFiles.length !== expectedRulePaths.size
    || ruleFiles.some(({ relativePath }) => !expectedRulePaths.has(relativePath))
    || builtRuleFiles.some(({ relativePath }) => !expectedRulePaths.has(relativePath))
  ) {
    throw new Error("ruleset artifact mismatch");
  }
  for (const entry of declaredRules) {
    const source = await readFile(join(sourceRules, entry.path));
    if (!/^[0-9a-f]{64}$/u.test(entry.sha256) || sha256(source) !== entry.sha256) {
      throw new Error("ruleset manifest hash mismatch");
    }
  }
  for (const sourceFile of ruleFiles) {
    const builtPath = join(builtRules, sourceFile.relativePath);
    if (!fileNames.has(`rules/opengrep/${sourceFile.relativePath}`)) throw new Error("ruleset artifact missing");
    const [source, built] = await Promise.all([readFile(sourceFile.path), readFile(builtPath)]);
    if (sha256(source) !== sha256(built)) throw new Error("ruleset artifact changed");
  }

  const clientIndex = (await readFile(join(distributionRoot, "client", "index.html"), "utf8"));
  const referencedAssets = new Set(
    [...clientIndex.matchAll(/(?:href|src)="\/assets\/([^"?#]+)"/gu)].map((match) => `client/assets/${match[1]}`),
  );
  const builtAssets = [...fileNames].filter((path) => path.startsWith("client/assets/"));
  if (
    referencedAssets.size === 0
    || builtAssets.length !== referencedAssets.size
    || builtAssets.some((path) => !referencedAssets.has(path))
    || [...referencedAssets].some((path) => !fileNames.has(path))
  ) {
    throw new Error("stale or missing client asset");
  }

  process.stdout.write(`${JSON.stringify({
    status: "ok",
    check: "release_artifacts",
    fileCount: files.length,
    totalBytes,
  })}\n`);
} catch {
  fail();
}
