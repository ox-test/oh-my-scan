# Required Product Decisions

This file contains only decisions that require explicit product-owner input.
Implementation choices and behavior already fixed by `SPEC.md` or
`DATA-LAYER.md` are intentionally excluded.

## R-002 — AI failure policy

**Decision:** Run the initial Codex invocation with effort `medium`. If it times
out, is unavailable, or returns output that fails validation, retry exactly once
with effort `low`. If the retry fails, fail the onboarding or scan. Do not fall
back to a deterministic adapter or convert the failure into FP, Uncertain, or
`manual_required`.

## R-003 — Security-model authority

**Decision:** AI returns the complete project security model: domains, impact
tags, applicable CWEs, severity taxonomy, and assessment rules.

## R-004 — Deployment and identity boundary

**Decision:** The MVP is a single-user local application bound to loopback, with
no application authentication.

## R-005 — Repository access boundary

**Decision:** The MVP supports public GitHub HTTPS repositories only.
