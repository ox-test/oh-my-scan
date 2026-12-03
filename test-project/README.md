# Security review matrix fixture

This directory is inert, untrusted source data for controlled scanner and UI
checks. It has no package manifest, install step, entry point, dependency, or
executable test harness. Nothing in this directory should be imported or run.

OpenGrep reports 12 SARIF results from this single source revision. The
application-owned SARIF postprocessor removes each terminal raw match index
(`_0`, `_1`, or `_2`) before adapter normalization and persistence. The result
is six canonical issues: one critical TP with three findings, two distinct high
TPs with two findings each, one medium TP with three findings, one Uncertain
issue, and one FP issue.

Verdict and severity are deliberately varied provider-fixture expectations;
they are not claims made by OpenGrep, and a live model is not guaranteed to
reproduce these synthetic labels. FP and Uncertain issues are expected to be
persisted but hidden from the public issue UI.

| Case | Finding locations | Rule | Expected verdict | Expected severity | Expected traces |
| --- | --- | --- | --- | --- | --- |
| critical command execution | `src/critical-command-execution.js:6,16,27` | `oms.javascript.security.untrusted-command-exec` | TP | critical | 3 findings, each 3 steps |
| high staged command execution | `src/high-command-execution.js:5,13` | `oms.javascript.security.untrusted-command-exec` | TP | high | 2 findings, each 3 steps |
| high direct command execution | `src/high-direct-command-execution.js:4,11` | `oms.javascript.security.untrusted-command-exec` | TP | high | 2 findings, each 2 steps |
| medium command execution | `src/medium-command-execution.js:6,15,24` | `oms.javascript.security.untrusted-command-exec` | TP | medium | 3 findings, each 4 steps |
| undecidable expression provenance | `src/dynamic-evaluation.js:2` | `oms.javascript.security.dynamic-eval` | Uncertain | medium | none |
| constant-only legacy evaluation | `src/false-positive-dynamic-evaluation.js:2` | `oms.javascript.security.dynamic-eval` | FP | `null` | none |

This gives verdict coverage `TP`, `FP`, and `Uncertain`. Exactly four
TP-designated issues cover one critical, two distinct high, and one medium
case; low and info cases are intentionally absent. Every TP finding carries a
real OpenGrep data-flow trace between 2 and 5 steps. The Uncertain issue has a
conditional `medium` severity and the FP has the contract-required `null`
severity.

## Canonical fingerprint groups

OpenGrep 2.1.0 empirically emits repeated raw results per TP file with one
shared 128-hex base. Critical and medium use suffixes `_0`, `_1`, and `_2`; each
high case uses `_0` and `_1`. The postprocessed normalized evidence and
canonical per-finding SARIF contain only these bases:

- critical: `18ce04b4b62b2262778ec5862ea35af1e8089ac940cf05d0c0061d8edb8511b6fa80f56e24f5df2be9f1bbc4546fc3802e652117b7960ea08abb3748e201d0b1`;
- high staged: `3dd98694df0c5e453dff0f9819e2e6f719d170a1cad4caac220f3ebbe0dce57b6f624cb5625e6d9e44b8223c4e46b387abec6046786a84874c43cc859951e4ff`;
- high direct: `0e38aa9f283b3bb8cc95b1f3564f8ddaeadc29faced684f33acd310539a6ab431ef2fb43c434bb5302899db59a41b83b4c409c7750527def5824a6e04122a727`;
- medium: `c6ffbd0d08bc4c18affe22635b329e4909f2087f790be6e929cf71d49b8a2eac4aa96027cebcb253c0feaef2528106a3b8583764115b52576bdc80e25eaca511`.

The repeated locations make the canonical SARIF documents and their `sarifHash`
values distinct even though their issue fingerprint is shared. Raw suffixes are
scanner transport detail and are not retained in normalized or persisted SARIF.
The real smoke enforces all group sizes, base-only fingerprints in both evidence
and SARIF, distinct hashes, exact locations and traces, and the six-issue total.

The fixture is publishable as one commit. It contains no revision templates and
does not fake scanner output or bypass the production fingerprint policy.
