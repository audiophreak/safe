# ADR-0041: Finding categories separate confirmed vulnerabilities from confirmed control observations

- **Status:** Accepted for M8 (owner decision 2026-12-04)
- **Relates to:** ADR-0027 and M7 release governance, ADR-0040

## Context

SAFE's evidence class `source_confirmed` is assigned to deterministic SAFE checks that read a configuration fact
from the target: native checks such as shell strict mode, and image configuration checks such as "runs as root".
Reports and metrics counted these together with runtime-confirmed vulnerabilities as "established" findings. The
evaluation then measured "precision of confirmed findings" over control observations that are not vulnerability
claims at all.

## Decision

- Every canonical finding carries a **category** next to its evidence class:
  - `confirmed_vulnerability`: runtime-confirmed under the M5 evidence rules;
  - `confirmed_control_observation`: a source-confirmed SAFE check, i.e. a configuration fact and not a
    vulnerability claim;
  - `suspected_vulnerability`;
  - `informational`: info severity;
  - `refuted`.
- **Where the category appears:**
  - Counts, headlines and evaluation metrics use categories, so control observations and informational findings
    never inflate vulnerability figures.
  - Markdown and HTML have a "Findings by category" table.
  - CSV has a `category` column, appended last so existing column positions stay stable.
  - SARIF has `properties.category`.
- **Unchanged:**
  - Evidence classes and the release-gate rules (both approved in M7). An open control observation of a blocking
    severity still blocks a release as established evidence; it is labelled and counted as a control observation.
  - The approved thresholds.
- **Confirmed-vulnerability precision** is measured only where confirmed vulnerabilities exist (runtime held-out
  set). Where there are none it is undefined, never 100 %. The historical 0/2 under the original classification is
  kept.

## Consequences

- The report JSON Schema gains a required `category` field on findings. Documents are built by SAFE, and exports
  are validated at write time.
- The console still shows evidence classes; showing categories there is backlog work (docs/milestone-roadmap.md),
  not an M8 requirement.
