# AI Scan Review

## MUST

The backend must be implemented in Node.js and TypeScript.
Code scanner: OpenGrep
AI invocations (security model, triage, remediation): codex (model: gpt-6-luna, effort: medium)

## 1. User facing workflow (webapp)

- User adds a new project by providing github repo link
- User can retry onboarding for a failed project
- User can start a new scan for the project
- User can see scan results as a list of issues
- User can open an issue and view it's details

## 2. MVP

### Terminology

A project is identified by its GitHub repository "url"

A scan is identified by "project" and scan "ID". A new scan ID is assigned whenever a scan is created for a project.
A scan runs against a fixed commit "SHA".
A scan completes after triage and remediation attempts for all new findings have finished.
An uncertain or manual_required remediation outcome does not fail the scan.
Issues, findings, triage results, remediation results, and scan/finding
registrations produced by a scan become visible atomically only after all
required analysis has succeeded. A failed scan publishes none of that scan's
analysis graph.

An issue is identified by "fingerprint" and "project": it is identified within a project by its fingerprint.
The same issue can be reported in multiple scans.

A finding is unique scanner evidence belonging to an issue and identified by issue and sarif.
The same finding may be registered in multiple scans.
Registering an existing finding in a new scan does not make the finding new.
Findings with the same fingerprint within a project represent the same issue.

Issue status:

- new: first reported in the selected scan
- open: reported in an earlier scan and still present in the selected scan

Issue severity: critical, high, medium, low, info

MVP limitations:

- FP and Uncertain issues are stored but are not shown in the UI
- Multiple scans can target the same commit SHA
- No "Ignored" issue status
- No "Verdict" for the issue: only TPs are shown to the user
- Only new issues are triaged
  - If the same FP or Uncertain issue appears in a later scan, it is not considered new and is not automatically triaged again
- Issue list and issue detail are available only for completed scans
- Failed project onboarding can be retried

### Triage

Security model defines the triage focus:

- project domains (impact-tags)
- applicable CWE classes
- severity taxonomy and assessment rules

Out of scope:
- subagents for a better domain focused triage / review
- cross agent coordination

Triage approach:

- Triage is performed once when an issue is first identified
- Triage takes SARIF for all findings registered for the issue in its first-seen scan
- Uses project security model
- One issue at a time for MVP
- Produces separate reachability and severity assessments in one triage run
- Reachability determines whether the reported vulnerable behavior can actually occur
- Severity measures the project-specific impact if that behavior can occur
- No visibility for FPs for MVP
- No visibility for Uncertain issues for MVP

Out of scope:
- can be queued
- sub-reviewers and judge

The exact triage prompt, input placeholders, and output schema are defined in [DATA-LAYER.md](DATA-LAYER.md#triage-ai-run).

### Remediation

Remediation approach:

- Only on new findings whose issue verdict is TP
- Runs as a separate step after triage
- One finding at a time for MVP
- Produces a patch for user review
- Is stored once per finding

Out of scope:
- patch correctness verification
- PoC generation
- project test gates

The exact remediation prompt, input placeholders, and output schema are defined in [DATA-LAYER.md](DATA-LAYER.md#remediation-ai-run).

### Intended high-level workflow

```mermaid
---
config:
  layout: dagre
  flowchart:
    wrappingWidth: 280
---
flowchart LR

    User["User"] --> |Web UI|App["WebApp"]
    App --> |Adding a new project|Projects["Project Registry / Queue"]
    Projects --> |Projects API|App
    PrjWorker["Onboarding Worker"] --> |State: In progress|Projects
    Projects --> |Takes next project|PrjWorker
    PrjWorker --> |Run onboarding job|PrjJob

    subgraph PrjJob["Onboarding Job (timeboxed)"]
        direction TB

        P0["Begin"]
        P1["Get source code"]
        P2["Build security model"]
        P3["Update project config"]
        P4["End"]

        P0 -.State: Downloading.-> P1 -.State: Identify security model.-> P2 -. State: Saving.-> P3 -.State: Completed.-> P4
    end
    PrjJob --> |Update states\nand project data|Projects

    App --> |New project scan|ScanReg["Scan Registry / Queue"]
    ScanReg --> |Scans API|App
    ScanReg --> |Takes next scan|ScanWorker["Scan worker"]
    ScanWorker --> |State: In progress|ScanReg
    ScanWorker --> |Resolve commit SHA\n and run scanning job|ScanJob

    subgraph ScanJob["Scan Job (timeboxed)"]
        direction TB

        T0["Begin"]
        T1["Get source code at SHA"]
        T2["Scan"]
        T3["Prepare scanner findings (unpublished)"]
        T4["Load project security model"]
        T5["Triage new issues"]
        T6["Collect triage results (unpublished)"]
        T7["Remediate new findings of TP issues"]
        T8["Publish scan graph atomically"]
        T9["End"]

        T0 -.State: Downloading.-> T1 -.State: Scanning.-> T2 -.State: Uploading findings.-> T3 -.State: Importing project data.-> T4 -.State: Triaging.-> T5 -.State: Saving triage results.-> T6 -.State: Remediating.-> T7 -.State: Saving.-> T8 -.State: Completed.-> T9
    end
    ScanJob --> |Update states\nand scan data|ScanReg
    ScanJob --> |Atomically publish completed scan graph|Issues["Issues and Findings"]
    Issues --> |Issues API|App
```

## 3. UI navigation

Below are main screens and flows between them.

```mermaid
---
config:
  layout: dagre
  flowchart:
    wrappingWidth: 280
---
flowchart TD
    Projects["Projects"] --> Register["Register project"]
    Projects --> Scans["Project's scans"]
    Scans --> Issues["Issues for selected scan"]
    Issues --> Detail["Issue details"]
```

## 4. UI sketches

These text wireframes describe screens visible to the user.

### 4.1 Projects

Each project shows counts from its highest-ID completed scan. If the project has
no completed scan, both counts are `0`. FP and Uncertain issues are excluded
from these counts.

```text
┌──────────────────────────────────────────────────────────────┐
│ Projects                                      [Add project]  │
├──────────────────────────────────────────────────────────────┤
│ Project 1          stage           open issues / new issues  │
│ Project 2          stage           open issues / new issues  │
│                                                              │
│ Select a project to open its scans.                          │
└──────────────────────────────────────────────────────────────┘
```

### 4.2 Register project

```text
┌──────────────────────────────────────────────────────────────┐
│ Register project                                             │
├──────────────────────────────────────────────────────────────┤
│ Name                                                         |
| Repository GitHub URL                                        │
│                                                              │
│                                                              │
│                                                              │
│                                                              │
│                                      [Register project]      │
└──────────────────────────────────────────────────────────────┘
```

### 4.3 Project's scans

Completed scans show their visible TP `open` and `new` issue counts. For queued,
in-progress, and failed scans both counts are unavailable (`null` in the API)
and the UI displays `—`, not `0`.

```text
┌──────────────────────────────────────────────────────────────┐
│ Project 1                       [New scan / Retry onboarding]│
├──────────────────────────────────────────────────────────────┤
│ Scan 1       stage        N open       N new      timestamp  │
│ Scan 2       stage        N open       N new      timestamp  │
│                                                              │
│ Select a scan to open its issues.                            │
└──────────────────────────────────────────────────────────────┘
```

`Retry onboarding` replaces `New scan` only when the project stage is `failed`.
After a durable retry is accepted, the same screen resumes stage polling.

### 4.4 Issues

For each issue, the list shows the primary SARIF location of its lowest-ID
finding registered in the selected scan. Opening the issue selects that same
finding by default.

```text
┌──────────────────────────────────────────────────────────────┐
│ Project 1 / Scan 2 / Issues                                  │
├──────────────────────────────────────────────────────────────┤
│ Filters: new/open, severity, impact-tags                     │
│                                                              │
│ List of issues                                               │
│ - issue, severity, location, impact-tags                     │
│ - issue, severity, location, impact-tags                     │
└──────────────────────────────────────────────────────────────┘
```

### 4.5 Issue details

The detail page shows the lowest-ID finding for the selected scan by default.
Previous/next finding controls traverse that issue's findings in ascending ID
order within the selected scan. Changing the finding refreshes the entire
content area below the header as one detail view. The source, data-flow trace,
and remediation content describe the selected finding; issue information and
triage remain issue-level and therefore stay unchanged. The controls are
disabled at the first and last finding. Source excerpts are loaded from the
project repository through a separate source request at the selected scan's
exact persisted commit SHA when issue detail is opened; the application never
substitutes a newer branch head. Failure to load source affects only the source
panel; persisted issue, triage, trace-location metadata, and remediation remain
available. A finding may have no data-flow trace; in that case the detail page
shows `No data-flow trace reported` and still shows its primary location.

```text
┌────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│ Project / Scan / Issue / Finding 1 of N                              [Previous finding] [Next finding]                                     │
├─────────────────────────────────────────┬───────────────────────────────────────────────────────────────────┬──────────────────────────────┤
│ ISSUE INFORMATION                       │ SOURCE AT SCANNED COMMIT                                          │ REMEDIATION                  │
│                                         │                                                                   │                              │
│ CWE / Title                             │ Repository-relative file path                                     │ Outcome                      │
│ Description                             │ Commit SHA                                                        │ Remediation confidence       │
│ Status                                  │                                                                   │ Remediation explanation      │
│ Severity                                │ Relevant source code                                              │ Proposed diff                │
│ Severity confidence                     │ Highlighted trace locations                                       │ Proposed diff                │
│ Severity rationale                      │                                                                   │ What changed                 │
│                                         │ [1] Source location                                               │ How this addresses the issue │
│ Reachability confidence                 │     Source line and surrounding context                           │  (Generated / Uncertain only)│
│ Reachability rationale                  │                                                                   │                              │
│ Reachability evidence                   │                                                                   │                              │
│ Prerequisites                           │ [2..N-1] Propagation locations                                    │ Validation recommendations   │
│ Impact                                  │          Relevant lines and surrounding context                   │  Limitations                 │
│ Relevant code locations                 │                                                                   │                              │
│                                         │ [N] Sink location                                                 │ Uncertainty / Missing context│
├─────────────────────────────────────────┤     Sink line and surrounding context                             │  (Uncertain only)            │
│ DATA-FLOW TRACE                         │                                                                   │                              │
│                                         │ Selected trace location is highlighted more strongly.             │ Why automated remediation    │
│ [1] Source                              │                                                                   │ was not generated            │
│     Location and explanation            │                                                                   │ (Manual required only)       │
│           │                             │                                                                   │                              │
│           ▼                             │                                                                   │ [View proposed diff]         │
│ [2..N-1] Propagation steps              │                                                                   │ (Generated / Uncertain only) │
│     Locations and explanations          │                                                                   │                              │
│           │                             │                                                                   │                              │
│           ▼                             │                                                                   │                              │
│ [N] Sink                                │                                                                   │                              │
│     Location and explanation            │                                                                   │                              │
└─────────────────────────────────────────┴───────────────────────────────────────────────────────────────────┴──────────────────────────────┘
```
