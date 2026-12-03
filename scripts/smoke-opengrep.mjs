import { realpath } from "node:fs/promises";
import { join } from "node:path";
import { OpenGrepScannerAdapter } from "../dist/server/server/adapters/opengrep/opengrep-scanner-adapter.js";
import { OpenGrepScannerError } from "../dist/server/server/adapters/opengrep/errors.js";
import {
  fail,
  printResult,
  processRunner,
  releaseConfig,
  repositoryRoot,
} from "./release-script-helpers.mjs";

const scanner = new OpenGrepScannerAdapter({
  processRunner,
  executable: releaseConfig.opengrepExecutable,
  commandTimeoutMs: releaseConfig.opengrepCommandTimeoutMs,
  maxProcessInputBytes: releaseConfig.maxProcessInputBytes,
  maxProcessOutputBytes: releaseConfig.maxProcessOutputBytes,
  maxFindings: releaseConfig.maxFindings,
});

const expectedDataflowFindingCount = 10;
const expectedTpIssueCount = 4;
const minimumDataflowTraceLength = 2;
const maximumDataflowTraceLength = 5;
const canonicalFingerprint = /^[0-9a-f]{128}$/u;

const expectedBaseline = new Map([
  ["src/critical-command-execution.js", {
    fingerprint: "18ce04b4b62b2262778ec5862ea35af1e8089ac940cf05d0c0061d8edb8511b6fa80f56e24f5df2be9f1bbc4546fc3802e652117b7960ea08abb3748e201d0b1",
    lines: [6, 16, 27],
    ruleId: "oms.javascript.security.untrusted-command-exec",
    traceLength: 3,
  }],
  ["src/dynamic-evaluation.js", {
    fingerprint: "9295d698bbb4ed8fb7c04722a8668b0a25208afcb3bdaa6c66ad0b2f084c0171b5ae4864e4ddff331c3b8cc3fec496cffb7ede15a6599f70959146281c1e480f",
    lines: [2],
    ruleId: "oms.javascript.security.dynamic-eval",
    traceLength: 0,
  }],
  ["src/false-positive-dynamic-evaluation.js", {
    fingerprint: "b2eea4d002fbdc9931f16b7337517bafe502b9975795c79751fe878f626a5c879d8c59e007858394f0477bbcc25cdd6c83bd21870385acb2c8378139084d9661",
    lines: [2],
    ruleId: "oms.javascript.security.dynamic-eval",
    traceLength: 0,
  }],
  ["src/high-command-execution.js", {
    fingerprint: "3dd98694df0c5e453dff0f9819e2e6f719d170a1cad4caac220f3ebbe0dce57b6f624cb5625e6d9e44b8223c4e46b387abec6046786a84874c43cc859951e4ff",
    lines: [5, 13],
    ruleId: "oms.javascript.security.untrusted-command-exec",
    traceLength: 3,
  }],
  ["src/high-direct-command-execution.js", {
    fingerprint: "0e38aa9f283b3bb8cc95b1f3564f8ddaeadc29faced684f33acd310539a6ab431ef2fb43c434bb5302899db59a41b83b4c409c7750527def5824a6e04122a727",
    lines: [4, 11],
    ruleId: "oms.javascript.security.untrusted-command-exec",
    traceLength: 2,
  }],
  ["src/medium-command-execution.js", {
    fingerprint: "c6ffbd0d08bc4c18affe22635b329e4909f2087f790be6e929cf71d49b8a2eac4aa96027cebcb253c0feaef2528106a3b8583764115b52576bdc80e25eaca511",
    lines: [6, 15, 24],
    ruleId: "oms.javascript.security.untrusted-command-exec",
    traceLength: 4,
  }],
]);

const expectedFindingCount = [...expectedBaseline.values()]
  .reduce((count, { lines }) => count + lines.length, 0);

function groupByPath(findings) {
  const grouped = new Map();
  for (const finding of findings) {
    const path = finding.primaryLocation.file;
    grouped.set(path, [...(grouped.get(path) ?? []), finding]);
  }
  return grouped;
}

function persistedSarifFingerprint(finding) {
  return finding.sarif.runs?.[0]?.results?.[0]?.fingerprints?.["matchBasedId/v1"];
}

function assertBaseline(findings) {
  if (
    findings.length !== expectedFindingCount
    || findings.some(({ fingerprint }) => !canonicalFingerprint.test(fingerprint))
    || new Set(findings.map(({ fingerprint }) => fingerprint)).size !== expectedBaseline.size
  ) {
    throw new Error("OpenGrep release fixture produced unexpected evidence");
  }
  const findingsByPath = groupByPath(findings);
  for (const [path, expected] of expectedBaseline) {
    const pathFindings = findingsByPath.get(path) ?? [];
    if (
      pathFindings.length !== expected.lines.length
      || new Set(pathFindings.map(({ sarifHash }) => sarifHash)).size !== expected.lines.length
      || pathFindings.some((finding) => (
        finding.issueMetadata.ruleId !== expected.ruleId
        || finding.fingerprint !== expected.fingerprint
        || persistedSarifFingerprint(finding) !== expected.fingerprint
        || (finding.trace?.length ?? 0) !== expected.traceLength
      ))
      || pathFindings.map(({ primaryLocation }) => primaryLocation.line)
        .sort((left, right) => left - right)
        .some((line, index) => line !== expected.lines[index])
    ) {
      throw new Error("OpenGrep release fixture produced unexpected evidence");
    }
  }
  const dataflowFindings = findings.filter(({ trace }) => (trace?.length ?? 0) > 0);
  if (
    dataflowFindings.length !== expectedDataflowFindingCount
    || dataflowFindings.some(({ trace }) => (
      (trace?.length ?? 0) < minimumDataflowTraceLength
      || (trace?.length ?? 0) > maximumDataflowTraceLength
    ))
  ) {
    throw new Error("OpenGrep release fixture requires ten bounded data-flow findings");
  }
}

try {
  const rootPath = await realpath(join(repositoryRoot, "test-project"));
  const findings = await scanner.scan({
    rootPath,
    commitSha: "0000000000000000000000000000000000000001",
    cleanup: async () => undefined,
  });
  assertBaseline(findings);
  printResult({
    status: "ok",
    tool: "opengrep",
    proof: "real_single_commit_grouped_sarif_matrix_normalized",
    findingCount: findings.length,
    issueCount: new Set(findings.map(({ fingerprint }) => fingerprint)).size,
    tpIssueCount: expectedTpIssueCount,
    dataflowFindingCount: findings.filter(({ trace }) => (trace?.length ?? 0) > 0).length,
    minimumDataflowTraceLength,
    maximumDataflowTraceLength,
  });
} catch (error) {
  fail("opengrep", error instanceof OpenGrepScannerError ? error.code : "smoke_failed");
}
