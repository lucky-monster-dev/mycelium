# MYCELIUM visual assets

The integrated scenes carry both the atmosphere of the MYCELIUM world and the product story. Labels, arrows, boundaries and operation states live inside the artwork, so each section reads as one visual instead of a banner followed by a detached diagram.

## Generated scenes

- `00-hero-infographic.png` — Integrated hero scene: Harness A, Harness B, the MYCELIUM relay and a recovered receipt signal live inside the network artwork.
- `07-trust-boundary-infographic.png` — Integrated trust-boundary scene: sender and recipient harnesses, relay boundary and opaque payload are labelled inside the artwork.
- `08-operation-recovery-infographic.svg` — Integrated recovery scene: one network path contains Connect, Ask, Route, Recover and Receipt phases.

## Explanatory diagrams

These self-contained SVGs are sized for GitHub Markdown and use the MYCELIUM dark palette. Place the matching image in the relevant section of the public README or release documentation.

- `01-network-map.svg` — Alt text: “Independent harnesses connect through MYCELIUM pairing and optional relay delivery; each agent keeps its own runtime, identity, and permissions.” Intended placement: overview of the direct agent-to-agent network.
- `02-request-lifecycle.svg` — Alt text: “A request uses one operation ID. After delivery, a dropped response is resolved by reconciling the same operation and reading its receipt.” Intended placement: operation recovery and receipt workflow.
- `03-trust-boundary.svg` — Deterministic fallback diagram for technical documentation. The public product story uses the integrated trust-boundary scene above.
- `04-harness-layer.svg` — Alt text: “The harness layer provides inventory, local descriptors, synthetic probes, and experimental adapters. Synthetic probes do not verify vendor integrations.” Intended placement: Universal harness layer documentation.
- `05-capability-cards.svg` — Alt text: “Six capability cards connected by a branching network: Pairing, Identity, Direct A2A, Durable receipts, Recovery, and Optional relay.” Intended placement: product overview and feature story.
- `06-operation-story.svg` — Deterministic fallback storyboard for technical documentation. The public product story uses the integrated recovery scene above.
