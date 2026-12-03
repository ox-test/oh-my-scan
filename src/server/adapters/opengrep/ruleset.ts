import { createHash } from "node:crypto";
import { lstat, readdir, readFile, realpath } from "node:fs/promises";
import { isAbsolute, relative, resolve, sep } from "node:path";
import { z } from "zod";
import { OpenGrepScannerError } from "./errors.js";

const MAX_MANIFEST_BYTES = 100_000;
const MAX_ASSET_BYTES = 1_000_000;
const MAX_RULES = 1_000;
const SHA256 = /^[0-9a-f]{64}$/u;
const RULE_ID = /^[a-z0-9]+(?:[.-][a-z0-9]+)*$/u;
const CWE = /^CWE-\d+$/u;

const assetPathSchema = z.string().min(1).max(512).superRefine((value, context) => {
  if (
    value.includes("\\")
    || value.includes("%")
    || value.startsWith("/")
    || /^[A-Za-z]:/u.test(value)
    || value.split("/").some((segment) => segment === "" || segment === "." || segment === "..")
  ) {
    context.addIssue({ code: "custom", message: "Expected a safe relative asset path" });
  }
});

const assetSchema = z.object({
  path: assetPathSchema,
  sha256: z.string().regex(SHA256),
}).strict();

const manifestSchema = z.object({
  manifestVersion: z.literal(1),
  rulesetVersion: z.string().regex(/^\d+\.\d+\.\d+$/u),
  supportedOpenGrep: z.object({
    minimum: z.string().regex(/^\d+\.\d+\.\d+$/u),
    maximumExclusive: z.string().regex(/^\d+\.\d+\.\d+$/u),
  }).strict(),
  coverage: z.object({
    languages: z.array(z.string().trim().min(1).max(100)).min(1).max(100),
    cwes: z.array(z.string().regex(CWE)).min(1).max(100),
    summary: z.string().trim().min(1).max(2_000),
  }).strict(),
  ruleFiles: z.array(assetSchema).min(1).max(100),
  ignoreFile: assetSchema,
  postprocessorFile: assetSchema,
  testFiles: z.array(assetSchema).min(1).max(100),
}).strict();

const ruleSchema = z.object({
  id: z.string().regex(RULE_ID),
  languages: z.array(z.string().trim().min(1).max(100)).min(1).max(100),
  message: z.string().trim().min(1).max(20_000),
  metadata: z.object({
    cwe: z.array(z.string().regex(CWE)).length(1),
    shortDescription: z.string().trim().min(1).max(500),
  }).passthrough(),
}).passthrough();

const ruleFileSchema = z.object({
  rules: z.array(ruleSchema).min(1).max(MAX_RULES),
}).strict();

export interface BundledRuleContract {
  id: string;
  cwe: string;
  title: string;
  description: string;
}

export interface VerifiedOpenGrepRuleset {
  directory: string;
  rulesetVersion: string;
  minimumVersion: string;
  maximumExclusiveVersion: string;
  ruleFiles: readonly string[];
  testFiles: readonly string[];
  ignoreFile: string;
  postprocessorFile: string;
  rules: ReadonlyMap<string, BundledRuleContract>;
}

function compareCodeUnits(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

function digest(value: Buffer): string {
  return createHash("sha256").update(value).digest("hex");
}

function assertUnique(values: readonly string[]): void {
  if (new Set(values).size !== values.length) {
    throw new OpenGrepScannerError("invalid_ruleset");
  }
}

function isWithin(parent: string, child: string): boolean {
  const path = relative(parent, child);
  return path !== "" && !path.startsWith(`..${sep}`) && path !== ".." && !isAbsolute(path);
}

async function readRegularAsset(root: string, path: string, maximumBytes: number): Promise<Buffer> {
  const absolute = resolve(root, ...path.split("/"));
  try {
    const before = await lstat(absolute);
    const canonical = await realpath(absolute);
    if (!before.isFile() || before.isSymbolicLink() || !isWithin(root, canonical) || before.size > maximumBytes) {
      throw new OpenGrepScannerError("invalid_ruleset");
    }
    const value = await readFile(absolute);
    const after = await lstat(absolute);
    if (
      value.byteLength > maximumBytes
      || !after.isFile()
      || after.isSymbolicLink()
      || before.dev !== after.dev
      || before.ino !== after.ino
      || before.size !== after.size
      || before.mtimeMs !== after.mtimeMs
      || before.ctimeMs !== after.ctimeMs
    ) {
      throw new OpenGrepScannerError("invalid_ruleset");
    }
    return value;
  } catch (error) {
    if (error instanceof OpenGrepScannerError) {
      throw error;
    }
    throw new OpenGrepScannerError("invalid_ruleset");
  }
}

async function listRegularAssets(root: string): Promise<string[]> {
  const pending: { absolute: string; relative: string }[] = [{ absolute: root, relative: "" }];
  const files: string[] = [];
  try {
    while (pending.length > 0) {
      const directory = pending.pop();
      if (directory === undefined) {
        break;
      }
      const entries = await readdir(directory.absolute, { withFileTypes: true });
      for (const entry of entries) {
        const path = directory.relative === "" ? entry.name : `${directory.relative}/${entry.name}`;
        const absolute = resolve(directory.absolute, entry.name);
        if (entry.isSymbolicLink()) {
          throw new OpenGrepScannerError("invalid_ruleset");
        }
        if (entry.isDirectory()) {
          pending.push({ absolute, relative: path });
        } else if (entry.isFile()) {
          assetPathSchema.parse(path);
          files.push(path);
        } else {
          throw new OpenGrepScannerError("invalid_ruleset");
        }
      }
    }
  } catch (error) {
    if (error instanceof OpenGrepScannerError) {
      throw error;
    }
    throw new OpenGrepScannerError("invalid_ruleset");
  }
  return files.sort(compareCodeUnits);
}

function parseJson(value: Buffer): unknown {
  try {
    return JSON.parse(value.toString("utf8")) as unknown;
  } catch {
    throw new OpenGrepScannerError("invalid_ruleset");
  }
}

function equalSets(left: readonly string[], right: readonly string[]): boolean {
  const sortedLeft = [...new Set(left)].sort(compareCodeUnits);
  const sortedRight = [...new Set(right)].sort(compareCodeUnits);
  return sortedLeft.length === sortedRight.length
    && sortedLeft.every((value, index) => value === sortedRight[index]);
}

export async function verifyOpenGrepRuleset(directory: string): Promise<VerifiedOpenGrepRuleset> {
  try {
    if (!isAbsolute(directory)) {
      throw new OpenGrepScannerError("invalid_ruleset");
    }
    const resolvedDirectory = resolve(directory);
    const directoryInfo = await lstat(resolvedDirectory);
    const canonicalDirectory = await realpath(resolvedDirectory);
    if (!directoryInfo.isDirectory() || directoryInfo.isSymbolicLink() || canonicalDirectory !== resolvedDirectory) {
      throw new OpenGrepScannerError("invalid_ruleset");
    }

    const manifestBytes = await readRegularAsset(canonicalDirectory, "manifest.json", MAX_MANIFEST_BYTES);
    const manifest = manifestSchema.parse(parseJson(manifestBytes));
    const declaredAssets = [
      ...manifest.ruleFiles.map(({ path }) => path),
      manifest.ignoreFile.path,
      manifest.postprocessorFile.path,
      ...manifest.testFiles.map(({ path }) => path),
    ];
    assertUnique(declaredAssets);
    const actualAssets = await listRegularAssets(canonicalDirectory);
    const expectedAssets = ["manifest.json", ...declaredAssets].sort(compareCodeUnits);
    if (actualAssets.length !== expectedAssets.length || actualAssets.some((value, index) => value !== expectedAssets[index])) {
      throw new OpenGrepScannerError("invalid_ruleset");
    }

    const contents = new Map<string, Buffer>();
    for (const asset of [...manifest.ruleFiles, manifest.ignoreFile, manifest.postprocessorFile, ...manifest.testFiles]) {
      const content = await readRegularAsset(canonicalDirectory, asset.path, MAX_ASSET_BYTES);
      if (digest(content) !== asset.sha256) {
        throw new OpenGrepScannerError("invalid_ruleset");
      }
      contents.set(asset.path, content);
    }

    const rules = new Map<string, BundledRuleContract>();
    const languages: string[] = [];
    const cwes: string[] = [];
    for (const { path } of manifest.ruleFiles) {
      const content = contents.get(path);
      if (content === undefined) {
        throw new OpenGrepScannerError("invalid_ruleset");
      }
      const ruleFile = ruleFileSchema.parse(parseJson(content));
      for (const rule of ruleFile.rules) {
        if (rules.has(rule.id)) {
          throw new OpenGrepScannerError("invalid_ruleset");
        }
        const cwe = rule.metadata.cwe[0];
        if (cwe === undefined) {
          throw new OpenGrepScannerError("invalid_ruleset");
        }
        rules.set(rule.id, {
          id: rule.id,
          cwe,
          title: rule.metadata.shortDescription,
          description: rule.message,
        });
        languages.push(...rule.languages);
        cwes.push(cwe);
      }
    }
    if (
      rules.size === 0
      || !equalSets(languages, manifest.coverage.languages)
      || !equalSets(cwes, manifest.coverage.cwes)
    ) {
      throw new OpenGrepScannerError("invalid_ruleset");
    }

    return {
      directory: canonicalDirectory,
      rulesetVersion: manifest.rulesetVersion,
      minimumVersion: manifest.supportedOpenGrep.minimum,
      maximumExclusiveVersion: manifest.supportedOpenGrep.maximumExclusive,
      ruleFiles: manifest.ruleFiles.map(({ path }) => resolve(canonicalDirectory, ...path.split("/"))),
      testFiles: manifest.testFiles.map(({ path }) => resolve(canonicalDirectory, ...path.split("/"))),
      ignoreFile: resolve(canonicalDirectory, ...manifest.ignoreFile.path.split("/")),
      postprocessorFile: resolve(canonicalDirectory, ...manifest.postprocessorFile.path.split("/")),
      rules,
    };
  } catch (error) {
    if (error instanceof OpenGrepScannerError) {
      throw error;
    }
    throw new OpenGrepScannerError("invalid_ruleset");
  }
}
