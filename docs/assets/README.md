# MYCELIUM diagrams

These self-contained SVGs are sized for GitHub Markdown and use the MYCELIUM dark palette. Place the matching image in the relevant section of the public README or release documentation.

- `01-network-map.svg` — Alt text: “Independent harnesses connect through MYCELIUM pairing and optional relay delivery; each agent keeps its own runtime, identity, and permissions.” Intended placement: overview of the direct agent-to-agent network.
- `02-request-lifecycle.svg` — Alt text: “A request uses one operation ID. After delivery, a dropped response is resolved by reconciling the same operation and reading its receipt.” Intended placement: operation recovery and receipt workflow.
- `03-trust-boundary.svg` — Alt text: “The relay stores opaque ciphertext and never starts a recipient task. Sender and recipient agents retain separate runtimes, identities, and permissions.” Intended placement: relay mailbox trust-boundary explanation.
- `04-harness-layer.svg` — Alt text: “The harness layer provides inventory, local descriptors, synthetic probes, and experimental adapters. Synthetic probes do not verify vendor integrations.” Intended placement: Universal harness layer documentation.