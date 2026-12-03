import { Buffer } from "node:buffer";
import { lstat, open, readFile, realpath, rm } from "node:fs/promises";
import { resolve } from "node:path";
import process from "node:process";

const MAXIMUM_INPUT_BYTES = 100_000_000;
const FINGERPRINT_KEY = "matchBasedId/v1";
const RAW_MATCH_BASED_FINGERPRINT = /^([0-9a-f]{128})_(0|[1-9]\d*)$/u;

function fail() {
  process.stderr.write("Invalid OpenGrep SARIF postprocess request\n");
  process.exitCode = 1;
}

function postprocess(document) {
  if (
    document === null
    || typeof document !== "object"
    || Array.isArray(document)
    || document.version !== "2.1.0"
    || !Array.isArray(document.runs)
    || document.runs.length !== 1
  ) {
    throw new Error("invalid SARIF document");
  }
  for (const run of document.runs) {
    if (run === null || typeof run !== "object" || Array.isArray(run) || !Array.isArray(run.results)) {
      throw new Error("invalid SARIF run");
    }
    for (const result of run.results) {
      if (
        result === null
        || typeof result !== "object"
        || Array.isArray(result)
        || result.fingerprints === null
        || typeof result.fingerprints !== "object"
        || Array.isArray(result.fingerprints)
      ) {
        throw new Error("invalid SARIF result");
      }
      const rawFingerprint = result.fingerprints[FINGERPRINT_KEY];
      const match = typeof rawFingerprint === "string"
        ? RAW_MATCH_BASED_FINGERPRINT.exec(rawFingerprint)
        : null;
      if (match?.[1] === undefined) {
        throw new Error("invalid OpenGrep fingerprint");
      }
      result.fingerprints[FINGERPRINT_KEY] = match[1];
    }
  }
  return document;
}

async function main() {
  if (process.argv.length !== 4) throw new Error("invalid arguments");
  const inputPath = resolve(process.argv[2]);
  const outputPath = resolve(process.argv[3]);
  if (inputPath === outputPath) throw new Error("in-place postprocess is forbidden");

  const [inputInfo, canonicalInput] = await Promise.all([lstat(inputPath), realpath(inputPath)]);
  if (
    !inputInfo.isFile()
    || inputInfo.isSymbolicLink()
    || inputInfo.size > MAXIMUM_INPUT_BYTES
    || canonicalInput !== inputPath
  ) {
    throw new Error("invalid input file");
  }
  const input = await readFile(inputPath, "utf8");
  if (Buffer.byteLength(input, "utf8") > MAXIMUM_INPUT_BYTES) throw new Error("input too large");
  const document = postprocess(JSON.parse(input));
  const serialized = `${JSON.stringify(document)}\n`;
  if (Buffer.byteLength(serialized, "utf8") > MAXIMUM_INPUT_BYTES) throw new Error("output too large");

  let output;
  let failure;
  try {
    output = await open(outputPath, "wx", 0o600);
    await output.writeFile(serialized, "utf8");
    await output.sync();
  } catch (error) {
    failure = error;
  }
  try {
    await output?.close();
  } catch (error) {
    failure ??= error;
  }
  if (failure !== undefined) {
    if (output !== undefined) await rm(outputPath, { force: true });
    throw failure;
  }
}

try {
  await main();
} catch {
  fail();
}
