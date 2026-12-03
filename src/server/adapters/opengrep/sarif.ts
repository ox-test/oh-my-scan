import { z } from "zod";
import {
  MAX_ARRAY_ITEMS,
  MAX_LONG_TEXT,
  MAX_SAFE_ID,
  MAX_SHORT_TEXT,
  repositoryPathSchema,
  sourceLocationSchema,
  type NormalizedFindingEvidence,
  type ScannerEvidenceInput,
} from "../../../shared/domain.js";
import { normalizeScannerEvidence } from "../../normalization.js";
import { OpenGrepScannerError } from "./errors.js";
import type { BundledRuleContract } from "./ruleset.js";

const SARIF_SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json";
const FINGERPRINT_KEY = "matchBasedId/v1";
const MATCH_BASED_FINGERPRINT = /^[0-9a-f]{128}$/u;
const CWE = /^CWE-\d+$/u;

const boundedText = (maximum: number) => z.string().trim().min(1).max(maximum);
const canonicalText = (maximum: number) => z.string().min(1).max(maximum)
  .refine((value) => value.trim() === value);
const positiveInteger = z.number().int().positive().max(MAX_SAFE_ID);
const nonNegativeInteger = z.number().int().nonnegative().max(MAX_SAFE_ID);

const regionSchema = z.object({
  startLine: positiveInteger,
  startColumn: positiveInteger.optional(),
  endLine: positiveInteger.optional(),
  endColumn: positiveInteger.optional(),
}).passthrough();

const artifactLocationSchema = z.object({
  uri: z.string().min(1).max(1_024),
  uriBaseId: z.string().optional(),
}).passthrough();

const physicalLocationSchema = z.object({
  artifactLocation: artifactLocationSchema,
  region: regionSchema,
}).passthrough();

const resultLocationSchema = z.object({
  physicalLocation: physicalLocationSchema,
}).passthrough();

const threadFlowLocationSchema = z.object({
  location: resultLocationSchema,
  nestingLevel: nonNegativeInteger.optional(),
}).passthrough();

const threadFlowSchema = z.object({
  locations: z.array(threadFlowLocationSchema).min(2).max(MAX_ARRAY_ITEMS),
}).passthrough();

const codeFlowSchema = z.object({
  threadFlows: z.array(threadFlowSchema).min(1).max(MAX_ARRAY_ITEMS),
}).passthrough();

const resultSchema = z.object({
  ruleId: boundedText(MAX_SHORT_TEXT),
  ruleIndex: nonNegativeInteger.optional(),
  message: z.object({ text: boundedText(MAX_LONG_TEXT) }).passthrough(),
  fingerprints: z.record(z.string(), z.string()),
  locations: z.array(resultLocationSchema).min(1).max(MAX_ARRAY_ITEMS),
  codeFlows: z.array(codeFlowSchema).min(1).max(MAX_ARRAY_ITEMS).optional(),
}).passthrough();

const ruleDescriptorSchema = z.object({
  id: boundedText(MAX_SHORT_TEXT),
  shortDescription: z.object({ text: boundedText(MAX_SHORT_TEXT) }).passthrough(),
  fullDescription: z.object({ text: boundedText(MAX_LONG_TEXT) }).passthrough(),
  properties: z.object({
    tags: z.array(z.string().min(1).max(MAX_SHORT_TEXT)).min(1).max(MAX_ARRAY_ITEMS),
  }).passthrough(),
}).passthrough();

const sarifSchema = z.object({
  version: z.literal("2.1.0"),
  $schema: z.literal(SARIF_SCHEMA),
  runs: z.array(z.object({
    invocations: z.array(z.object({
      executionSuccessful: z.literal(true),
      toolExecutionNotifications: z.array(z.unknown()).max(0),
    }).passthrough()).length(1),
    tool: z.object({
      driver: z.object({
        name: z.literal("Opengrep"),
        semanticVersion: z.string().regex(/^\d+\.\d+\.\d+$/u),
        rules: z.array(ruleDescriptorSchema).min(1).max(1_000),
      }).passthrough(),
    }).passthrough(),
    results: z.array(resultSchema),
  }).passthrough()).length(1),
}).passthrough();

const persistedRegionSchema = z.object({
  startLine: positiveInteger,
  startColumn: positiveInteger.optional(),
  endLine: positiveInteger.optional(),
  endColumn: positiveInteger.optional(),
}).strict();
const persistedLocationSchema = z.object({
  physicalLocation: z.object({
    artifactLocation: z.object({ uri: repositoryPathSchema }).strict(),
    region: persistedRegionSchema,
  }).strict(),
}).strict();
const persistedThreadFlowSchema = z.object({
  locations: z.array(z.object({ location: persistedLocationSchema }).strict()).min(2).max(MAX_ARRAY_ITEMS),
}).strict();
const persistedCodeFlowSchema = z.object({
  threadFlows: z.array(persistedThreadFlowSchema).min(1).max(MAX_ARRAY_ITEMS),
}).strict();
const persistedRuleSchema = z.object({
  id: canonicalText(MAX_SHORT_TEXT),
  shortDescription: z.object({ text: canonicalText(MAX_SHORT_TEXT) }).strict(),
  fullDescription: z.object({ text: canonicalText(MAX_LONG_TEXT) }).strict(),
  properties: z.object({ tags: z.array(z.string().regex(CWE)).length(1) }).strict(),
}).strict();
const persistedResultSchema = z.object({
  ruleId: canonicalText(MAX_SHORT_TEXT),
  ruleIndex: z.literal(0),
  message: z.object({ text: canonicalText(MAX_LONG_TEXT) }).strict(),
  fingerprints: z.object({
    [FINGERPRINT_KEY]: canonicalText(1_024).refine((value) => MATCH_BASED_FINGERPRINT.test(value)),
  }).strict(),
  locations: z.array(persistedLocationSchema).min(1).max(MAX_ARRAY_ITEMS),
  codeFlows: z.array(persistedCodeFlowSchema).min(1).max(MAX_ARRAY_ITEMS).optional(),
}).strict();
const persistedFindingSarifSchema = z.object({
  version: z.literal("2.1.0"),
  runs: z.array(z.object({
    tool: z.object({
      driver: z.object({
        name: z.literal("OpenGrep"),
        rules: z.array(persistedRuleSchema).length(1),
      }).strict(),
    }).strict(),
    results: z.array(persistedResultSchema).length(1),
  }).strict()).length(1),
}).strict();

interface SafeLocation {
  file: string;
  line: number;
  column?: number;
  endLine?: number;
  endColumn?: number;
}

interface MinimalSarifRegion {
  startLine: number;
  startColumn?: number;
  endLine?: number;
  endColumn?: number;
}

interface MinimalSarifLocation {
  physicalLocation: {
    artifactLocation: { uri: string };
    region: MinimalSarifRegion;
  };
}

interface MinimalCodeFlow {
  threadFlows: {
    locations: { location: MinimalSarifLocation }[];
  }[];
}

function compareCodeUnits(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

function requirePostprocessedFingerprint(fingerprint: string | undefined): string {
  if (
    fingerprint === undefined
    || fingerprint.length > 1_024
    || fingerprint.trim() !== fingerprint
  ) {
    throw new OpenGrepScannerError("invalid_sarif");
  }
  if (!MATCH_BASED_FINGERPRINT.test(fingerprint)) {
    throw new OpenGrepScannerError("invalid_sarif");
  }
  return fingerprint;
}

function parseJsonDocument(output: string, maximumBytes: number): unknown {
  if (Buffer.byteLength(output, "utf8") > maximumBytes) {
    throw new OpenGrepScannerError("invalid_sarif");
  }
  try {
    return JSON.parse(output) as unknown;
  } catch {
    throw new OpenGrepScannerError("invalid_sarif");
  }
}

function safeRepositoryUri(uri: string): string {
  if (
    uri.includes("%")
    || uri.includes("?")
    || uri.includes("#")
    || uri.startsWith("//")
    || /^[A-Za-z][A-Za-z0-9+.-]*:/u.test(uri)
  ) {
    throw new OpenGrepScannerError("invalid_sarif");
  }
  const parsed = repositoryPathSchema.safeParse(uri);
  if (!parsed.success) {
    throw new OpenGrepScannerError("invalid_sarif");
  }
  return parsed.data;
}

function toSafeLocation(location: z.infer<typeof resultLocationSchema>): SafeLocation {
  const artifact = location.physicalLocation.artifactLocation;
  if (artifact.uriBaseId !== undefined && artifact.uriBaseId !== "%SRCROOT%") {
    throw new OpenGrepScannerError("invalid_sarif");
  }
  const region = location.physicalLocation.region;
  const parsed = sourceLocationSchema.safeParse({
    file: safeRepositoryUri(artifact.uri),
    line: region.startLine,
    ...(region.startColumn === undefined ? {} : { column: region.startColumn }),
    ...(region.endLine === undefined ? {} : { endLine: region.endLine }),
    ...(region.endColumn === undefined ? {} : { endColumn: region.endColumn }),
  });
  if (!parsed.success || (region.endColumn !== undefined && region.endLine === undefined)) {
    throw new OpenGrepScannerError("invalid_sarif");
  }
  return parsed.data;
}

function toMinimalLocation(location: SafeLocation): MinimalSarifLocation {
  return {
    physicalLocation: {
      artifactLocation: { uri: location.file },
      region: {
        startLine: location.line,
        ...(location.column === undefined ? {} : { startColumn: location.column }),
        ...(location.endLine === undefined ? {} : { endLine: location.endLine }),
        ...(location.endColumn === undefined ? {} : { endColumn: location.endColumn }),
      },
    },
  };
}

function requireDescriptorContract(
  descriptor: z.infer<typeof ruleDescriptorSchema>,
  bundledRules: ReadonlyMap<string, BundledRuleContract>,
): BundledRuleContract {
  const cweTags = descriptor.properties.tags.filter((tag) => CWE.test(tag));
  const bundled = bundledRules.get(descriptor.id);
  if (
    bundled === undefined
    || cweTags.length !== 1
    || cweTags[0] !== bundled.cwe
    || descriptor.shortDescription.text !== bundled.title
    || descriptor.fullDescription.text !== bundled.description
  ) {
    throw new OpenGrepScannerError("invalid_sarif");
  }
  return bundled;
}

function normalizeTrace(codeFlows: readonly z.infer<typeof codeFlowSchema>[] | undefined): {
  trace?: ScannerEvidenceInput["trace"];
  codeFlows?: MinimalCodeFlow[];
} {
  if (codeFlows === undefined) {
    return {};
  }
  const trace: NonNullable<ScannerEvidenceInput["trace"]> = [];
  const minimalCodeFlows = codeFlows.map((codeFlow) => ({
    threadFlows: codeFlow.threadFlows.map((threadFlow) => ({
      locations: threadFlow.locations.map((threadLocation, index) => {
        const location = toSafeLocation(threadLocation.location);
        trace.push({
          kind: index === 0 ? "source" : index === threadFlow.locations.length - 1 ? "sink" : "propagation",
          location,
        });
        if (trace.length > MAX_ARRAY_ITEMS) {
          throw new OpenGrepScannerError("invalid_sarif");
        }
        return { location: toMinimalLocation(location) };
      }),
    })),
  }));
  return { trace, codeFlows: minimalCodeFlows };
}

function metadataIdentity(value: ScannerEvidenceInput["issueMetadata"]): string {
  return `${value.ruleId}\u0000${value.cwe}\u0000${value.title}\u0000${value.description}`;
}

export interface OpenGrepSarifParseOptions {
  maximumBytes: number;
  maximumFindings: number;
  scannerVersion: string;
  bundledRules: ReadonlyMap<string, BundledRuleContract>;
}

/**
 * Reconstructs the scanner-agnostic location projection from the canonical
 * per-finding SARIF persisted by this adapter. This is deliberately narrower
 * than scanner ingestion: it accepts no runtime scanner metadata and never
 * consults a tool installation.
 */
export function projectPersistedOpenGrepSarif(sarif: Record<string, unknown>): {
  primaryLocation: z.infer<typeof sourceLocationSchema>;
  trace: NonNullable<ScannerEvidenceInput["trace"]>;
} {
  try {
    const document = persistedFindingSarifSchema.parse(sarif);
    const run = document.runs[0];
    const result = run?.results[0];
    const rule = run?.tool.driver.rules[0];
    if (
      result === undefined
      || rule === undefined
      || result.ruleId !== rule.id
      || result.message.text !== rule.fullDescription.text
    ) throw new OpenGrepScannerError("invalid_sarif");
    const primaryLocation = result.locations[0] === undefined ? undefined : toSafeLocation(result.locations[0]);
    if (primaryLocation === undefined) throw new OpenGrepScannerError("invalid_sarif");
    return {
      primaryLocation,
      trace: normalizeTrace(result.codeFlows).trace ?? [],
    };
  } catch (error) {
    if (error instanceof OpenGrepScannerError) throw error;
    throw new OpenGrepScannerError("invalid_sarif");
  }
}

export function parseOpenGrepSarif(
  output: string,
  options: OpenGrepSarifParseOptions,
): readonly NormalizedFindingEvidence[] {
  try {
    const document = sarifSchema.parse(parseJsonDocument(output, options.maximumBytes));
    const run = document.runs[0];
    if (
      run === undefined
      || run.results.length > options.maximumFindings
      || run.tool.driver.semanticVersion !== options.scannerVersion
    ) {
      throw new OpenGrepScannerError("invalid_sarif");
    }

    const descriptors = run.tool.driver.rules;
    const descriptorIndexes = new Map<string, number>();
    for (const [index, descriptor] of descriptors.entries()) {
      if (descriptorIndexes.has(descriptor.id)) {
        throw new OpenGrepScannerError("invalid_sarif");
      }
      requireDescriptorContract(descriptor, options.bundledRules);
      descriptorIndexes.set(descriptor.id, index);
    }
    if (
      descriptorIndexes.size !== options.bundledRules.size
      || [...options.bundledRules.keys()].some((ruleId) => !descriptorIndexes.has(ruleId))
    ) {
      throw new OpenGrepScannerError("invalid_sarif");
    }

    const findings: NormalizedFindingEvidence[] = [];
    const metadataByFingerprint = new Map<string, string>();
    for (const result of run.results) {
      const descriptorIndex = descriptorIndexes.get(result.ruleId);
      if (
        descriptorIndex === undefined
        || (result.ruleIndex !== undefined && result.ruleIndex !== descriptorIndex)
      ) {
        throw new OpenGrepScannerError("invalid_sarif");
      }
      const descriptor = descriptors[descriptorIndex];
      if (descriptor === undefined) {
        throw new OpenGrepScannerError("invalid_sarif");
      }
      const bundled = requireDescriptorContract(descriptor, options.bundledRules);
      if (result.message.text !== bundled.description) {
        throw new OpenGrepScannerError("invalid_sarif");
      }

      const fingerprint = requirePostprocessedFingerprint(result.fingerprints[FINGERPRINT_KEY]);
      const locations = result.locations.map(toSafeLocation);
      const primaryLocation = locations[0];
      if (primaryLocation === undefined) {
        throw new OpenGrepScannerError("invalid_sarif");
      }
      const normalizedTrace = normalizeTrace(result.codeFlows);
      const issueMetadata = {
        ruleId: bundled.id,
        cwe: bundled.cwe,
        title: bundled.title,
        description: bundled.description,
      };
      const identity = metadataIdentity(issueMetadata);
      const previousIdentity = metadataByFingerprint.get(fingerprint);
      if (previousIdentity !== undefined && previousIdentity !== identity) {
        throw new OpenGrepScannerError("invalid_sarif");
      }
      metadataByFingerprint.set(fingerprint, identity);

      const minimalSarif = {
        version: "2.1.0",
        runs: [{
          tool: {
            driver: {
              name: "OpenGrep",
              rules: [{
                id: bundled.id,
                shortDescription: { text: bundled.title },
                fullDescription: { text: bundled.description },
                properties: { tags: [bundled.cwe] },
              }],
            },
          },
          results: [{
            ruleId: bundled.id,
            ruleIndex: 0,
            message: { text: bundled.description },
            fingerprints: { [FINGERPRINT_KEY]: fingerprint },
            locations: locations.map(toMinimalLocation),
            ...(normalizedTrace.codeFlows === undefined ? {} : { codeFlows: normalizedTrace.codeFlows }),
          }],
        }],
      };
      const validatedMinimalSarif = z.record(z.string(), z.json()).parse(minimalSarif);
      findings.push(normalizeScannerEvidence({
        fingerprint,
        sarif: validatedMinimalSarif,
        issueMetadata,
        primaryLocation,
        ...(normalizedTrace.trace === undefined ? {} : { trace: normalizedTrace.trace }),
      }));
    }
    return findings.sort((left, right) => {
      const fingerprintOrder = compareCodeUnits(left.fingerprint, right.fingerprint);
      return fingerprintOrder === 0 ? compareCodeUnits(left.sarifHash, right.sarifHash) : fingerprintOrder;
    });
  } catch (error) {
    if (error instanceof OpenGrepScannerError) {
      throw error;
    }
    throw new OpenGrepScannerError("invalid_sarif");
  }
}
