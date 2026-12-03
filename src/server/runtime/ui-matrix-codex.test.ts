import { createHash } from "node:crypto";
import { chmod, copyFile, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { tpTriageOutputSchema } from "../../shared/provider-contracts.js";
import { NodeProcessRunner } from "../process/process-runner.js";
import {
  CodexRemediationAdapter,
  CodexSecurityModelAdapter,
  CodexTriageAdapter,
} from "../adapters/codex/analysis-adapters.js";
import { CodexJsonRunner } from "../adapters/codex/codex-json-runner.js";
import { CodexRemediationRunner } from "../adapters/codex/codex-remediation-runner.js";
import { GitRemediationWorkspaceFactory } from "../adapters/git/remediation-workspace.js";
import type { SourceCheckout, SourceCheckoutFile } from "../ports.js";

interface MatrixCase {
  path: string;
  lines: readonly number[];
  source: string;
  verdict: "TP" | "FP" | "Uncertain";
  severity: "critical" | "high" | "medium" | null;
}

const matrix: readonly MatrixCase[] = [
  {
    path: "src/critical-command-execution.js",
    lines: [6, 16, 27],
    source: "    childProcess.exec(requestedCommand, () => response.end());",
    verdict: "TP",
    severity: "critical",
  },
  {
    path: "src/high-command-execution.js",
    lines: [5, 13],
    source: "    childProcess.exec(command, () => response.end());",
    verdict: "TP",
    severity: "high",
  },
  {
    path: "src/high-direct-command-execution.js",
    lines: [4, 11],
    source: "    childProcess.exec(request.params.command, () => response.end());",
    verdict: "TP",
    severity: "high",
  },
  {
    path: "src/medium-command-execution.js",
    lines: [6, 15, 24],
    source: "    childProcess.exec(command, () => response.end());",
    verdict: "TP",
    severity: "medium",
  },
  {
    path: "src/dynamic-evaluation.js",
    lines: [2],
    source: "  return eval(expression);",
    verdict: "Uncertain",
    severity: "medium",
  },
  {
    path: "src/false-positive-dynamic-evaluation.js",
    lines: [2],
    source: '  return eval("40 + 2");',
    verdict: "FP",
    severity: null,
  },
];

const temporaryDirectories: string[] = [];
const fixturePath = resolve(dirname(fileURLToPath(import.meta.url)), "fixtures/ui-matrix-codex.js");

function findingSarif(path: string, line: number) {
  return {
    version: "2.1.0",
    runs: [{
      results: [{
        locations: [{
          physicalLocation: {
            artifactLocation: { uri: path },
            region: { startLine: line },
          },
        }],
      }],
    }],
  };
}

async function adapters(): Promise<{
  securityModel: CodexSecurityModelAdapter;
  triage: CodexTriageAdapter;
  remediation: CodexRemediationAdapter;
  checkout: SourceCheckout;
}> {
  const root = await mkdtemp(join(tmpdir(), "oms-ui-matrix-codex-test-"));
  temporaryDirectories.push(root);
  const executable = join(root, "ui-matrix-codex.js");
  const codexHome = join(root, "codex-home");
  const temporaryRoot = join(root, "temporary");
  const remediationTemporaryRoot = join(root, "remediation-temporary");
  const checkoutRoot = join(root, "checkout");
  await Promise.all([
    copyFile(fixturePath, executable),
    mkdir(codexHome),
    mkdir(temporaryRoot),
    mkdir(remediationTemporaryRoot),
    mkdir(join(checkoutRoot, "src"), { recursive: true }),
  ]);
  const remediationFiles: SourceCheckoutFile[] = [];
  for (const entry of matrix) {
    const lines = Array.from({ length: Math.max(...entry.lines) }, (_, index) => `// filler ${String(index + 1)}`);
    for (const line of entry.lines) lines[line - 1] = entry.source;
    const content = `${lines.join("\n")}\n`;
    await writeFile(join(checkoutRoot, entry.path), content, "utf8");
    remediationFiles.push({
      path: entry.path,
      mode: "100644",
      size: Buffer.byteLength(content, "utf8"),
      sha256: createHash("sha256").update(content).digest("hex"),
      text: true,
    });
  }
  await chmod(executable, 0o700);
  const runner = new CodexJsonRunner({
    processRunner: new NodeProcessRunner(),
    executable,
    codexHome,
    commandTimeoutMs: 10_000,
    maxProcessInputBytes: 2_000_000,
    maxProcessOutputBytes: 1_000_000,
    maxPromptBytes: 1_000_000,
    maxModelOutputBytes: 500_000,
    temporaryRoot,
  });
  const remediationRunner = new CodexRemediationRunner({
    processRunner: new NodeProcessRunner(),
    executable,
    codexHome,
    commandTimeoutMs: 10_000,
    maxProcessInputBytes: 2_000_000,
    maxProcessOutputBytes: 1_000_000,
    maxPromptBytes: 1_000_000,
    maxModelOutputBytes: 500_000,
    temporaryRoot,
  });
  const workspaces = new GitRemediationWorkspaceFactory({
    processRunner: new NodeProcessRunner(),
    gitExecutable: "git",
    commandTimeoutMs: 10_000,
    maxProcessInputBytes: 1_000_000,
    maxProcessOutputBytes: 1_000_000,
    maxRepositoryBytes: 2_000_000,
    maxRepositoryFiles: 100,
    temporaryRoot: remediationTemporaryRoot,
  });
  return {
    securityModel: new CodexSecurityModelAdapter(runner),
    triage: new CodexTriageAdapter(remediationRunner),
    remediation: new CodexRemediationAdapter(remediationRunner, workspaces),
    checkout: {
      rootPath: checkoutRoot,
      commitSha: "a".repeat(40),
      remediationFiles,
      cleanup: async () => undefined,
    },
  };
}

afterEach(async () => {
  await Promise.all(temporaryDirectories.splice(0).map((path) => rm(path, { force: true, recursive: true })));
});

describe("UI matrix deterministic Codex executable", () => {
  it("passes both Codex protocols and captures the exact issue/finding remediation matrix", async () => {
    const analysis = await adapters();
    const projectSecurityModel = await analysis.securityModel.analyze({
      repositorySource: '{"files":[{"path":"README.md","content":"UI matrix fixture","truncated":false}]}',
    });
    expect(projectSecurityModel.applicableCwes).toEqual(["CWE-78", "CWE-95"]);
    expect(projectSecurityModel.domains.flatMap(({ impactTags }) => impactTags)).toContain("code-execution");

    const observed = [];
    for (const entry of matrix) {
      const issueFindingsSarif = entry.lines.map((line) => findingSarif(entry.path, line));
      const triage = await analysis.triage.analyze({
        projectSecurityModel,
        issueFindingsSarif,
      }, analysis.checkout);
      observed.push({
        path: entry.path,
        findings: issueFindingsSarif.length,
        verdict: triage.reachability.verdict,
        severity: triage.severity?.level ?? null,
      });
      expect(triage.reachability.relevantCodeLocations).toHaveLength(entry.lines.length);
      expect(triage.reachability.evidence).toHaveLength(entry.verdict === "Uncertain" ? 0 : entry.lines.length);

      if (triage.reachability.verdict === "TP") {
        const validatedTriageResult = tpTriageOutputSchema.parse(triage);
        for (const index of entry.lines.keys()) {
          const remediation = await analysis.remediation.analyze({
            findingSarif: issueFindingsSarif[index],
            validatedTriageResult,
          }, analysis.checkout);
          expect(remediation.outcome).toBe("generated");
          if (remediation.outcome === "generated") {
            expect(remediation.proposedDiff).toContain(`--- a/${entry.path}`);
            expect(remediation.proposedDiff).toContain(`-${entry.source}`);
            expect(remediation.proposedDiff).toContain("Unsafe command execution blocked");
          }
        }
      }
    }

    expect(observed).toEqual(matrix.map((entry) => ({
      path: entry.path,
      findings: entry.lines.length,
      verdict: entry.verdict,
      severity: entry.severity,
    })));
    expect(await readFile(join(analysis.checkout.rootPath, matrix[0]!.path), "utf8")).toContain(matrix[0]!.source);
  }, 30_000);
});
