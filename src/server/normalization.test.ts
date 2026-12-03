import { describe, expect, it } from "vitest";
import { canonicalSarifHash, canonicalizeJson, normalizeScannerEvidence, parsePersistedFinding } from "./normalization.js";

const metadata = { ruleId: "rule", cwe: "CWE-95", title: "Title", description: "Description" };
const location = { file: "src/index.ts", line: 1 };

describe("canonical normalized scanner evidence", () => {
  it("sorts keys recursively and derives a lowercase SHA-256 golden", () => {
    const sarif = { z: 1, version: "2.1.0", runs: [], a: { b: 2, a: 1 } };
    expect(canonicalizeJson(sarif)).toBe('{"a":{"a":1,"b":2},"runs":[],"version":"2.1.0","z":1}');
    expect(canonicalSarifHash(sarif)).toBe("8fd02f7fb9529247f53e4f065ef09eff1b4188c64d43ff2a812a7b1ae58d2bdb");
    expect(canonicalSarifHash({ a: { a: 1, b: 2 }, runs: [], version: "2.1.0", z: 1 })).toBe(canonicalSarifHash(sarif));
    expect(canonicalizeJson({ "😀": 4, Ω: 3, é: 2, a: 1, Z: 0 })).toBe('{"Z":0,"a":1,"é":2,"Ω":3,"😀":4}');
  });

  it("orders numeric-like keys directly without JSON.stringify reordering them", () => {
    const first = { 10: { 2: "two", 1: "one", "01": "zero-one", 10: "ten" }, 2: true, 1: false, "01": null };
    const second = { "01": null, 1: false, 10: { "01": "zero-one", 1: "one", 10: "ten", 2: "two" }, 2: true };
    const expected = '{"01":null,"1":false,"10":{"01":"zero-one","1":"one","10":"ten","2":"two"},"2":true}';
    expect(canonicalizeJson(first)).toBe(expected);
    expect(canonicalizeJson(second)).toBe(expected);
    expect(canonicalSarifHash(first)).toBe(canonicalSarifHash(second));
  });

  it("rejects non-JSON values before canonicalization", () => {
    expect(() => canonicalizeJson({ value: undefined })).toThrow();
    expect(() => canonicalizeJson({ value: Number.NaN })).toThrow();
    expect(() => canonicalizeJson({ value: 1n })).toThrow();
  });

  it("does not trust a scanner-provided hash and returns canonical evidence", () => {
    const input = { fingerprint: "stable", sarif: { z: 1, a: 2 }, issueMetadata: metadata, primaryLocation: location };
    const normalized = normalizeScannerEvidence(input);
    expect(normalized.sarifHash).toBe(canonicalSarifHash(input.sarif));
    expect(Object.keys(normalized.sarif)).toEqual(["a", "z"]);
    expect(() => normalizeScannerEvidence({ ...input, sarifHash: "0".repeat(64) } as never)).toThrow();
  });

  it("rejects persisted SARIF/hash disagreement before repository output", () => {
    const sarif = { version: "2.1.0", runs: [] };
    const valid = { id: 1, issueId: 2, sarif, sarifHash: canonicalSarifHash(sarif), createdAt: "2026-12-01T12:00:00.000Z" };
    expect(parsePersistedFinding(valid)).toEqual(valid);
    expect(() => parsePersistedFinding({ ...valid, sarifHash: "0".repeat(64) })).toThrow(/does not match/u);
  });
});
