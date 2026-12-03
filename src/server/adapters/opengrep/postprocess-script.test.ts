import { lstat, mkdtemp, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import type { ProcessRequest } from "../../ports.js";
import { NodeProcessRunner } from "../../process/process-runner.js";

const repositoryRoot = resolve(dirname(fileURLToPath(import.meta.url)), "../../../..");
const scriptPath = join(repositoryRoot, "scripts/postprocess-opengrep-sarif.mjs");
const temporaryDirectories: string[] = [];
const base = "a".repeat(128);

async function temporaryDirectory(): Promise<string> {
  const path = await mkdtemp(join(tmpdir(), "oms-postprocess-test-"));
  temporaryDirectories.push(path);
  return path;
}

function request(root: string, input: string, output: string): ProcessRequest {
  return {
    executable: process.execPath,
    args: [scriptPath, input, output],
    cwd: root,
    environment: { HOME: root, LANG: "C", LC_ALL: "C", TMPDIR: root },
    timeoutMs: 10_000,
    maxInputBytes: 1_000_000,
    maxOutputBytes: 100_000,
  };
}

function sarif(fingerprints = [`${base}_0`, `${base}_1`, `${base}_2`]) {
  return {
    version: "2.1.0",
    $schema: "preserved",
    runs: [{
      tool: { driver: { name: "Opengrep" } },
      results: fingerprints.map((fingerprint, index) => ({
        ruleId: "rule",
        fingerprints: { "matchBasedId/v1": fingerprint, other: `preserved-${String(index)}` },
        locations: [{ line: index + 1 }],
        properties: { preserved: true },
      })),
      properties: { preserved: true },
    }],
  };
}

afterEach(async () => {
  await Promise.all(temporaryDirectories.splice(0).map((path) => rm(path, { force: true, recursive: true })));
});

describe("OpenGrep SARIF fingerprint postprocessor script", () => {
  it("strips only canonical terminal indexes and preserves every other JSON value", async () => {
    const root = await temporaryDirectory();
    const input = join(root, "input.sarif");
    const output = join(root, "output.sarif");
    const original = sarif();
    await writeFile(input, JSON.stringify(original), { flag: "wx", mode: 0o600 });

    const result = await new NodeProcessRunner().run(request(root, input, output));
    expect(result).toEqual({ exitCode: 0, stdout: "", stderr: "" });
    const processed = JSON.parse(await readFile(output, "utf8")) as ReturnType<typeof sarif>;
    expect(processed).toEqual({
      ...original,
      runs: [{
        ...original.runs[0],
        results: original.runs[0]!.results.map((finding) => ({
          ...finding,
          fingerprints: { ...finding.fingerprints, "matchBasedId/v1": base },
        })),
      }],
    });
    expect((await lstat(output)).mode & 0o777).toBe(0o600);
  });

  it("accepts a canonical zero-result SARIF document", async () => {
    const root = await temporaryDirectory();
    const input = join(root, "input.sarif");
    const output = join(root, "output.sarif");
    const value = sarif([]);
    await writeFile(input, JSON.stringify(value));
    expect(await new NodeProcessRunner().run(request(root, input, output))).toMatchObject({ exitCode: 0 });
    expect(JSON.parse(await readFile(output, "utf8"))).toEqual(value);
  });

  it.each([
    ["malformed JSON", "not json"],
    ["missing suffix", JSON.stringify(sarif([base]))],
    ["leading-zero index", JSON.stringify(sarif([`${base}_00`]))],
    ["negative index", JSON.stringify(sarif([`${base}_-1`]))],
    ["uppercase hash", JSON.stringify(sarif([`${"A".repeat(128)}_0`]))],
    ["short hash", JSON.stringify(sarif([`${"a".repeat(127)}_0`]))],
    ["multiple runs", JSON.stringify({ ...sarif(), runs: [...sarif().runs, ...sarif().runs] })],
  ])("fails closed for %s without creating output", async (_name, value) => {
    const root = await temporaryDirectory();
    const input = join(root, "input.sarif");
    const output = join(root, "output.sarif");
    await writeFile(input, value);
    const result = await new NodeProcessRunner().run(request(root, input, output));
    expect(result.exitCode).toBe(1);
    expect(result.stdout).toBe("");
    expect(result.stderr).not.toContain(root);
    await expect(lstat(output)).rejects.toMatchObject({ code: "ENOENT" });
  });

  it("rejects in-place, existing-output, and symlink-input requests without damaging files", async () => {
    const root = await temporaryDirectory();
    const input = join(root, "input.sarif");
    const alias = join(root, "alias.sarif");
    const output = join(root, "output.sarif");
    const original = JSON.stringify(sarif());
    await writeFile(input, original);
    await writeFile(output, "keep");
    await symlink(input, alias);

    expect((await new NodeProcessRunner().run(request(root, input, input))).exitCode).toBe(1);
    expect(await readFile(input, "utf8")).toBe(original);
    expect((await new NodeProcessRunner().run(request(root, input, output))).exitCode).toBe(1);
    expect(await readFile(output, "utf8")).toBe("keep");
    await rm(output);
    expect((await new NodeProcessRunner().run(request(root, alias, output))).exitCode).toBe(1);
    await expect(lstat(output)).rejects.toMatchObject({ code: "ENOENT" });
  });
});
