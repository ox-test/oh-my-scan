import { z } from "zod";
import {
  MAX_ARRAY_ITEMS,
  MAX_LONG_TEXT,
  MAX_SAFE_ID,
  MAX_SHORT_TEXT,
  projectSecurityModelSchema,
  type ProjectSecurityModel,
} from "../../../shared/domain.js";
import {
  remediationModelOutputSchema,
  severityAssessmentSchema,
  triageOutputSchema,
  type RemediationModelOutput,
  type TriageOutput,
} from "../../../shared/provider-contracts.js";

export type JsonSchemaDocument = Readonly<Record<string, unknown>>;

export interface CodexTransportContract<T> {
  readonly jsonSchema: JsonSchemaDocument;
  decode(value: unknown): T;
}

const textSchema = (maximum = MAX_SHORT_TEXT): JsonSchemaDocument => ({
  type: "string",
  minLength: 1,
  maxLength: maximum,
});

const nullable = (schema: JsonSchemaDocument): JsonSchemaDocument => ({
  anyOf: [schema, { type: "null" }],
});

const strictObject = (properties: Readonly<Record<string, JsonSchemaDocument>>): JsonSchemaDocument => ({
  type: "object",
  properties,
  required: Object.keys(properties),
  additionalProperties: false,
});

const boundedText = (maximum = MAX_SHORT_TEXT) => z.string().trim().min(1).max(maximum);
const confidence = ["low", "medium", "high"] as const;
const severities = ["critical", "high", "medium", "low", "info"] as const;

const evidenceLocationJsonSchema = strictObject({
  file: textSchema(1_024),
  line: { type: "integer", minimum: 1, maximum: MAX_SAFE_ID },
  explanation: textSchema(MAX_LONG_TEXT),
});

const evidenceLocationTransportSchema = z.object({
  file: z.string().min(1).max(1_024),
  line: z.number().int().positive().max(MAX_SAFE_ID),
  explanation: boundedText(MAX_LONG_TEXT),
}).strict();

const severityJsonSchema = strictObject({
  level: { type: "string", enum: severities },
  confidence: { type: "string", enum: confidence },
  rationale: textSchema(MAX_LONG_TEXT),
  impact: textSchema(MAX_LONG_TEXT),
  impactTags: {
    type: "array",
    items: textSchema(),
    minItems: 1,
    maxItems: MAX_ARRAY_ITEMS,
  },
});

const securityModelJsonSchema = strictObject({
  domains: {
    type: "array",
    items: strictObject({
      name: textSchema(),
      impactTags: {
        type: "array",
        items: textSchema(),
        minItems: 1,
        maxItems: MAX_ARRAY_ITEMS,
      },
    }),
    minItems: 1,
    maxItems: MAX_ARRAY_ITEMS,
  },
  applicableCwes: {
    type: "array",
    items: { type: "string", pattern: "^CWE-[0-9]+$" },
    minItems: 1,
    maxItems: MAX_ARRAY_ITEMS,
  },
  severityTaxonomy: strictObject({
    critical: textSchema(MAX_LONG_TEXT),
    high: textSchema(MAX_LONG_TEXT),
    medium: textSchema(MAX_LONG_TEXT),
    low: textSchema(MAX_LONG_TEXT),
    info: textSchema(MAX_LONG_TEXT),
  }),
  assessmentRules: {
    type: "array",
    items: textSchema(MAX_LONG_TEXT),
    minItems: 1,
    maxItems: MAX_ARRAY_ITEMS,
  },
});

const reachabilityTransportSchema = z.object({
  verdict: z.enum(["TP", "FP", "Uncertain"]),
  confidence: z.enum(confidence),
  rationale: boundedText(MAX_LONG_TEXT),
  evidence: z.array(evidenceLocationTransportSchema).max(MAX_ARRAY_ITEMS),
  relevantCodeLocations: z.array(evidenceLocationTransportSchema).max(MAX_ARRAY_ITEMS),
  prerequisites: z.array(boundedText(MAX_LONG_TEXT)).max(MAX_ARRAY_ITEMS),
  uncertaintyOrMissingContext: boundedText(MAX_LONG_TEXT).nullable(),
}).strict();

const triageTransportSchema = z.object({
  reachability: reachabilityTransportSchema,
  severity: severityAssessmentSchema.nullable(),
}).strict();

const triageJsonSchema = strictObject({
  reachability: strictObject({
    verdict: { type: "string", enum: ["TP", "FP", "Uncertain"] },
    confidence: { type: "string", enum: confidence },
    rationale: textSchema(MAX_LONG_TEXT),
    evidence: {
      type: "array",
      items: evidenceLocationJsonSchema,
      maxItems: MAX_ARRAY_ITEMS,
    },
    relevantCodeLocations: {
      type: "array",
      items: evidenceLocationJsonSchema,
      maxItems: MAX_ARRAY_ITEMS,
    },
    prerequisites: {
      type: "array",
      items: textSchema(MAX_LONG_TEXT),
      maxItems: MAX_ARRAY_ITEMS,
    },
    uncertaintyOrMissingContext: nullable(textSchema(MAX_LONG_TEXT)),
  }),
  severity: nullable(severityJsonSchema),
});

const remediationTransportSchema = z.object({
  outcome: z.enum(["generated", "uncertain", "manual_required"]),
  remediationConfidence: z.enum(confidence),
  remediationExplanation: boundedText(MAX_LONG_TEXT),
  limitations: z.array(boundedText(MAX_LONG_TEXT)).max(MAX_ARRAY_ITEMS),
  whatChanged: boundedText(MAX_LONG_TEXT).nullable(),
  howThisAddressesIssue: boundedText(MAX_LONG_TEXT).nullable(),
  validationRecommendations: z.array(boundedText(MAX_LONG_TEXT)).min(1).max(MAX_ARRAY_ITEMS).nullable(),
  uncertaintyOrMissingContext: boundedText(MAX_LONG_TEXT).nullable(),
  whyNotGenerated: boundedText(MAX_LONG_TEXT).nullable(),
}).strict();

const remediationJsonSchema = strictObject({
  outcome: { type: "string", enum: ["generated", "uncertain", "manual_required"] },
  remediationConfidence: { type: "string", enum: confidence },
  remediationExplanation: textSchema(MAX_LONG_TEXT),
  limitations: {
    type: "array",
    items: textSchema(MAX_LONG_TEXT),
    maxItems: MAX_ARRAY_ITEMS,
  },
  whatChanged: nullable(textSchema(MAX_LONG_TEXT)),
  howThisAddressesIssue: nullable(textSchema(MAX_LONG_TEXT)),
  validationRecommendations: nullable({
    type: "array",
    items: textSchema(MAX_LONG_TEXT),
    minItems: 1,
    maxItems: MAX_ARRAY_ITEMS,
  }),
  uncertaintyOrMissingContext: nullable(textSchema(MAX_LONG_TEXT)),
  whyNotGenerated: nullable(textSchema(MAX_LONG_TEXT)),
});

function decodeTriage(value: unknown): TriageOutput {
  const wire = triageTransportSchema.parse(value);
  const { uncertaintyOrMissingContext, ...reachability } = wire.reachability;
  if (wire.reachability.verdict === "Uncertain") {
    if (uncertaintyOrMissingContext === null || wire.severity === null) throw new Error("invalid triage branch");
    return triageOutputSchema.parse({
      reachability: { ...reachability, uncertaintyOrMissingContext },
      severity: wire.severity,
    });
  }
  if (uncertaintyOrMissingContext !== null) throw new Error("invalid triage branch");
  if ((wire.reachability.verdict === "FP") !== (wire.severity === null)) {
    throw new Error("invalid triage severity branch");
  }
  return triageOutputSchema.parse({ reachability, severity: wire.severity });
}

function decodeRemediation(value: unknown): RemediationModelOutput {
  const wire = remediationTransportSchema.parse(value);
  const common = {
    outcome: wire.outcome,
    remediationConfidence: wire.remediationConfidence,
    remediationExplanation: wire.remediationExplanation,
    limitations: wire.limitations,
  };
  if (wire.outcome === "manual_required") {
    if (
      wire.whatChanged !== null
      || wire.howThisAddressesIssue !== null
      || wire.validationRecommendations !== null
      || wire.uncertaintyOrMissingContext !== null
      || wire.whyNotGenerated === null
    ) throw new Error("invalid manual remediation branch");
    return remediationModelOutputSchema.parse({ ...common, whyNotGenerated: wire.whyNotGenerated });
  }
  if (
    wire.whatChanged === null
    || wire.howThisAddressesIssue === null
    || wire.validationRecommendations === null
    || wire.whyNotGenerated !== null
  ) throw new Error("invalid patch remediation branch");
  const patch = {
    ...common,
    whatChanged: wire.whatChanged,
    howThisAddressesIssue: wire.howThisAddressesIssue,
    validationRecommendations: wire.validationRecommendations,
  };
  if (wire.outcome === "uncertain") {
    if (wire.uncertaintyOrMissingContext === null) throw new Error("invalid uncertain remediation branch");
    return remediationModelOutputSchema.parse({
      ...patch,
      uncertaintyOrMissingContext: wire.uncertaintyOrMissingContext,
    });
  }
  if (wire.uncertaintyOrMissingContext !== null) throw new Error("invalid generated remediation branch");
  return remediationModelOutputSchema.parse(patch);
}

export const securityModelTransportContract: CodexTransportContract<ProjectSecurityModel> = {
  jsonSchema: securityModelJsonSchema,
  decode: (value) => projectSecurityModelSchema.parse(value),
};

export const triageTransportContract: CodexTransportContract<TriageOutput> = {
  jsonSchema: triageJsonSchema,
  decode: decodeTriage,
};

export const remediationModelTransportContract: CodexTransportContract<RemediationModelOutput> = {
  jsonSchema: remediationJsonSchema,
  decode: decodeRemediation,
};

const supportedKeywords = new Set([
  "type",
  "properties",
  "required",
  "additionalProperties",
  "items",
  "minItems",
  "maxItems",
  "minLength",
  "maxLength",
  "minimum",
  "maximum",
  "pattern",
  "enum",
  "anyOf",
]);

function lintSchemaNode(value: unknown, path: string, root: boolean): void {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error(`invalid schema node at ${path}`);
  }
  const schema = value as Record<string, unknown>;
  for (const key of Object.keys(schema)) {
    if (!supportedKeywords.has(key)) throw new Error(`unsupported schema keyword at ${path}.${key}`);
  }
  if (root && (schema.type !== "object" || "anyOf" in schema)) {
    throw new Error("transport schema root must be an object");
  }
  if (schema.type === "object") {
    const properties = schema.properties;
    const required = schema.required;
    if (
      typeof properties !== "object"
      || properties === null
      || Array.isArray(properties)
      || !Array.isArray(required)
      || schema.additionalProperties !== false
    ) throw new Error(`non-strict object schema at ${path}`);
    const propertyNames = Object.keys(properties);
    if (
      required.some((name) => typeof name !== "string")
      || new Set(required).size !== required.length
      || propertyNames.length !== required.length
      || propertyNames.some((name) => !required.includes(name))
    ) throw new Error(`object properties must all be required at ${path}`);
    for (const [name, child] of Object.entries(properties)) lintSchemaNode(child, `${path}.${name}`, false);
  }
  if (schema.type === "array") lintSchemaNode(schema.items, `${path}[]`, false);
  if ("anyOf" in schema) {
    if (!Array.isArray(schema.anyOf) || schema.anyOf.length === 0) throw new Error(`invalid anyOf at ${path}`);
    schema.anyOf.forEach((child, index) => lintSchemaNode(child, `${path}.anyOf[${String(index)}]`, false));
  }
}

export function validateTransportJsonSchema(schema: JsonSchemaDocument): void {
  lintSchemaNode(schema, "$", true);
}
