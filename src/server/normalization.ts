import { createHash } from "node:crypto";
import { z } from "zod";
import {
  normalizedFindingEvidenceStructuralSchema,
  persistedFindingStructuralSchema,
  scannerEvidenceInputSchema,
  type NormalizedFindingEvidence,
  type PersistedFinding,
  type ScannerEvidenceInput,
} from "../shared/domain.js";

type JsonValue = z.infer<ReturnType<typeof z.json>>;

const compareCodeUnits = (left: string, right: string) => (left < right ? -1 : left > right ? 1 : 0);

function serializeJson(value: JsonValue): string {
  if (value === null || typeof value === "boolean" || typeof value === "number" || typeof value === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(serializeJson).join(",")}]`;
  }
  const members = Object.keys(value)
    .sort(compareCodeUnits)
    .map((key) => `${JSON.stringify(key)}:${serializeJson(value[key] as JsonValue)}`);
  return `{${members.join(",")}}`;
}

export function canonicalizeJson(value: unknown): string {
  return serializeJson(z.json().parse(value));
}

export function canonicalSarifHash(sarif: unknown): string {
  return createHash("sha256").update(canonicalizeJson(sarif), "utf8").digest("hex");
}

export function normalizeScannerEvidence(input: ScannerEvidenceInput): NormalizedFindingEvidence {
  const parsed = scannerEvidenceInputSchema.parse(input);
  const canonicalSarif = JSON.parse(canonicalizeJson(parsed.sarif)) as typeof parsed.sarif;
  return normalizedFindingEvidenceStructuralSchema.parse({
    ...parsed,
    sarif: canonicalSarif,
    sarifHash: canonicalSarifHash(canonicalSarif),
  });
}

export function parsePersistedFinding(input: unknown): PersistedFinding {
  const parsed = persistedFindingStructuralSchema.parse(input);
  const expectedHash = canonicalSarifHash(parsed.sarif);
  if (parsed.sarifHash !== expectedHash) {
    throw new z.ZodError([{
      code: "custom",
      path: ["sarifHash"],
      message: "Stored SARIF hash does not match canonical SARIF",
      input: parsed.sarifHash,
    }]);
  }
  return parsed;
}
