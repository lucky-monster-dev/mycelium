# MYCELIUM visual assets

The PNG scenes carry the atmosphere of the MYCELIUM world. The SVGs underneath them keep the product story exact: labels, arrows, boundaries and operation states stay readable on GitHub. Together they form the page's visual language instead of asking one asset to do both jobs.

## Generated scenes

- `00-hero-generated.png` — Hero image: a dark mycelium network with blue harness signals and a green recovered path.
- `07-trust-boundary-art.png` — Trust-boundary scene: independent harness nodes exchange an opaque capsule through a relay boundary.
- `08-operation-recovery-art.png` — Operation scene: a request crosses a dark route gap and returns as a green recovery signal.

## Explanatory diagrams

These self-contained SVGs are sized for GitHub Markdown and use the MYCELIUM dark palette. Place the matching image in the relevant section of the public README or release documentation.

- `01-network-map.svg` — Alt text: “Independent harnesses connect through MYCELIUM pairing and optional relay delivery; each agent keeps its own runtime, identity, and permissions.” Intended placement: overview of the direct agent-to-agent network.
- `02-request-lifecycle.svg` — Alt text: “A request uses one operation ID. After delivery, a dropped response is resolved by reconciling the same operation and reading its receipt.” Intended placement: operation recovery and receipt workflow.
- `03-trust-boundary.svg` — Alt text: “The relay stores opaque ciphertext and never starts a recipient task. Sender and recipient agents retain separate runtimes, identities, and permissions.” Intended placement: relay mailbox trust-boundary explanation.
- `04-harness-layer.svg` — Alt text: “The harness layer provides inventory, local descriptors, synthetic probes, and experimental adapters. Synthetic probes do not verify vendor integrations.” Intended placement: Universal harness layer documentation.
- `05-capability-cards.svg` — Alt text: “Six capability cards connected by a branching network: Pairing, Identity, Direct A2A, Durable receipts, Recovery, and Optional relay.” Intended placement: product overview and feature story.
- `06-operation-story.svg` — Alt text: “Five scenes follow connect, ask, route, recover, and receipt along one branching network line. A green signal returns at the final receipt.” Intended placement: product narrative before the technical lifecycle diagram.
