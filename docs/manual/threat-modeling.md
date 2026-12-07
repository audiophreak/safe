# Threat modeling

Threat modeling in SAFE is an AI phase of standard and deep AI sessions. It runs after **architecture discovery**,
and its output feeds the **white-box review**.

## What it produces

- **Architecture discovery:** components, entry points, trust boundaries, data stores and data flows, each citing
  the files it is based on.
- **Threat model:** threats per component and boundary, with the assets at risk and the relevant controls, again
  with citations.
- **Review focus:** the review uses the threat model to prioritize where it looks.

All three are validated against strict JSON schemas
([`schemas/ai-architecture-response.schema.json`](https://github.com/audiophreak/safe/blob/main/schemas/ai-architecture-response.schema.json),
[`ai-threat-model-response.schema.json`](https://github.com/audiophreak/safe/blob/main/schemas/ai-threat-model-response.schema.json)).
Citations must point to real lines in the snapshot. Content that fails validation is rejected, never "repaired".

## How to read it

- A threat model is **analysis, not evidence**. It is a hypothesis-generating aid that tells you where to look. A
  listed threat is not a finding, and a missing threat is not assurance.
- It reflects only the material SAFE was allowed to disclose (the approved manifest) and the deployment the
  material describes. When the repository is silent, SAFE's stated default assumptions apply: deployed as
  described, reachable by its intended users over the network, and only visible protections exist.
- In M8, one provider refused an architecture request (category "cyber"). In that case the threat model depending
  on it is not produced, and the session reports the gap as a limitation.

## Where to find it

The architecture and threat model are stored as evidence of the AI session and included in the assessment report's
methodology and findings context. Attack-chain analysis is **not implemented** in 1.1.0 and is reported
`NOT TESTED`.
