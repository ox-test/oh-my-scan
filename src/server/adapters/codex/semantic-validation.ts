import type { ProjectSecurityModel } from "../../../shared/domain.js";
import type { TriageOutput } from "../../../shared/provider-contracts.js";

export function validateTriageSemantics(
  output: TriageOutput,
  model: ProjectSecurityModel,
): TriageOutput {
  if (output.severity !== null) {
    const allowedTags = new Set(model.domains.flatMap(({ impactTags }) => impactTags));
    if (
      new Set(output.severity.impactTags).size !== output.severity.impactTags.length
      || output.severity.impactTags.some((tag) => !allowedTags.has(tag))
    ) {
      throw new Error("triage impact tag was not supplied");
    }
  }
  return output;
}
