import { describe, expect, it } from "vitest";
import { OpenGrepScannerError } from "./errors.js";
import { projectPersistedOpenGrepSarif } from "./sarif.js";

function location(file: string, line: number) {
  return {
    physicalLocation: {
      artifactLocation: { uri: file },
      region: { startLine: line, startColumn: 2, endLine: line, endColumn: 9 },
    },
  };
}

function persistedFindingSarif() {
  return {
    version: "2.1.0",
    runs: [{
      tool: {
        driver: {
          name: "OpenGrep",
          rules: [{
            id: "oms.javascript.security.untrusted-command-exec",
            shortDescription: { text: "Untrusted data in shell command" },
            fullDescription: { text: "HTTP request data reaches a shell command execution sink." },
            properties: { tags: ["CWE-78"] },
          }],
        },
      },
      results: [{
        ruleId: "oms.javascript.security.untrusted-command-exec",
        ruleIndex: 0,
        message: { text: "HTTP request data reaches a shell command execution sink." },
        fingerprints: { "matchBasedId/v1": "1".repeat(128) },
        locations: [location("src/server.ts", 8)],
        codeFlows: [{
          threadFlows: [{
            locations: [
              { location: location("src/server.ts", 4) },
              { location: location("src/server.ts", 6) },
              { location: location("src/server.ts", 8) },
            ],
          }],
        }],
      }],
    }],
  };
}

type PersistedFixture = ReturnType<typeof persistedFindingSarif>;

function expectInvalid(mutate: (value: PersistedFixture) => void): void {
  const value = structuredClone(persistedFindingSarif());
  mutate(value);
  expect(() => projectPersistedOpenGrepSarif(value)).toThrowError(OpenGrepScannerError);
}

describe("persisted OpenGrep SARIF projection", () => {
  it("projects the exact canonical per-finding shape with an optional trace", () => {
    expect(projectPersistedOpenGrepSarif(persistedFindingSarif())).toEqual({
      primaryLocation: {
        file: "src/server.ts",
        line: 8,
        column: 2,
        endLine: 8,
        endColumn: 9,
      },
      trace: [
        { kind: "source", location: { file: "src/server.ts", line: 4, column: 2, endLine: 4, endColumn: 9 } },
        { kind: "propagation", location: { file: "src/server.ts", line: 6, column: 2, endLine: 6, endColumn: 9 } },
        { kind: "sink", location: { file: "src/server.ts", line: 8, column: 2, endLine: 8, endColumn: 9 } },
      ],
    });

    const withoutTrace = persistedFindingSarif();
    delete (withoutTrace.runs[0]!.results[0] as Partial<PersistedFixture["runs"][number]["results"][number]>).codeFlows;
    expect(projectPersistedOpenGrepSarif(withoutTrace).trace).toEqual([]);
  });

  it("rejects document and tool shape drift", () => {
    expectInvalid((value) => { delete (value as Partial<PersistedFixture>).version; });
    expectInvalid((value) => { value.runs[0]!.tool.driver.name = "Opengrep"; });
    expectInvalid((value) => {
      (value.runs[0]!.tool.driver as typeof value.runs[0]["tool"]["driver"] & { semanticVersion?: string }).semanticVersion = "2.1.0";
    });
    expectInvalid((value) => {
      (value as PersistedFixture & { $schema?: string }).$schema = "https://example.invalid/schema";
    });
  });

  it("rejects unknown, missing, or mismatched rule and result data", () => {
    expectInvalid((value) => { value.runs[0]!.tool.driver.rules[0]!.id = "unknown.rule"; });
    expectInvalid((value) => { value.runs[0]!.results[0]!.ruleId = "unknown.rule"; });
    expectInvalid((value) => { value.runs[0]!.results[0]!.ruleIndex = 1; });
    expectInvalid((value) => { value.runs[0]!.results[0]!.message.text = "different"; });
    expectInvalid((value) => {
      (value.runs[0]!.results[0] as typeof value.runs[0]["results"][number] & { extra?: boolean }).extra = true;
    });
    expectInvalid((value) => {
      value.runs[0]!.tool.driver.rules[0]!.properties.tags = ["security"];
    });
  });

  it("rejects missing, extra, empty, or malformed fingerprints", () => {
    expectInvalid((value) => {
      delete (value.runs[0]!.results[0]!.fingerprints as Partial<Record<"matchBasedId/v1", string>>)["matchBasedId/v1"];
    });
    expectInvalid((value) => { value.runs[0]!.results[0]!.fingerprints["matchBasedId/v1"] = ""; });
    expectInvalid((value) => { value.runs[0]!.results[0]!.fingerprints["matchBasedId/v1"] = " padded "; });
    expectInvalid((value) => { value.runs[0]!.results[0]!.fingerprints["matchBasedId/v1"] = `${"1".repeat(128)}_0`; });
    expectInvalid((value) => { value.runs[0]!.results[0]!.fingerprints["matchBasedId/v1"] = "A".repeat(128); });
    expectInvalid((value) => {
      (value.runs[0]!.results[0]!.fingerprints as Record<string, string>).other = "unknown";
    });
  });

  it("rejects unsafe or structurally invalid primary locations", () => {
    expectInvalid((value) => { value.runs[0]!.results[0]!.locations = []; });
    expectInvalid((value) => {
      value.runs[0]!.results[0]!.locations[0]!.physicalLocation.artifactLocation.uri = "../secret.ts";
    });
    expectInvalid((value) => {
      value.runs[0]!.results[0]!.locations[0]!.physicalLocation.region.startLine = 0;
    });
    expectInvalid((value) => {
      (value.runs[0]!.results[0]!.locations[0]!.physicalLocation.artifactLocation as { uri: string; uriBaseId?: string }).uriBaseId = "%SRCROOT%";
    });
  });

  it("rejects unknown, truncated, or unsafe code-flow shapes", () => {
    expectInvalid((value) => {
      value.runs[0]!.results[0]!.codeFlows[0]!.threadFlows[0]!.locations.pop();
      value.runs[0]!.results[0]!.codeFlows[0]!.threadFlows[0]!.locations.pop();
    });
    expectInvalid((value) => {
      value.runs[0]!.results[0]!.codeFlows[0]!.threadFlows[0]!.locations[1]!.location.physicalLocation.artifactLocation.uri = "file:///private/source.ts";
    });
    expectInvalid((value) => {
      (value.runs[0]!.results[0]!.codeFlows[0]!.threadFlows[0]!.locations[0] as { location: ReturnType<typeof location>; nestingLevel?: number }).nestingLevel = 0;
    });
    expectInvalid((value) => { value.runs[0]!.results[0]!.codeFlows = []; });
  });
});
