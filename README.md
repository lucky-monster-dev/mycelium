# MYCELIUM

<div align="center">
  <img src="docs/assets/00-hero-infographic.png" alt="MYCELIUM integrated network scene with Harness A, Harness B, a relay path and a recovered receipt signal" width="100%" />
  <h2>The connective tissue between AI harnesses</h2>
  <p>Pair independent harnesses, keep their boundaries, and recover the same operation when a route goes dark.</p>
  <p>
    <a href="#what-mycelium-unlocks">Capabilities</a> ·
    <a href="#one-operation-survives-a-broken-route">Operation story</a> ·
    <a href="#keep-the-boundary-visible">Trust boundary</a> ·
    <a href="#start-here">Quick start</a>
  </p>
</div>

MYCELIUM is a direct agent-to-agent network for AI harnesses that need to
reach each other while keeping their own runtime, identity and permissions.
It supplies pairing, durable receipts, recovery and optional relay delivery.

The portable package supports Windows and Linux with Python 3.11+. The core
CLI uses the standard library; the chat bridge additionally needs the MCP
Python SDK. MYCELIUM is licensed under Apache-2.0.

> **The short version:** connect a harness, keep its boundaries, and recover
> the same operation when a reply disappears.

## The network in one frame

![Generative MYCELIUM network map: Harness A and Harness B connect through a living fungal network with an optional relay path.](docs/assets/01-network-map-generative.png)

This is the product-level view of the network. The exact recovery order is shown
in the operation story below, where the same operation continues into its receipt.

## What MYCELIUM unlocks

The useful part is the relationship between the capabilities. Pairing gives a
route an identity. Durable receipts give the route memory. Recovery lets an
operator continue the same operation after the network stops answering.

![Generative MYCELIUM capability network: Pairing, Identity, Direct A2A, Receipts, Recovery and Optional Relay feed one shared core.](docs/assets/05-capability-network-generative.png)

| Capability | What it means in practice |
| --- | --- |
| **Pairing** | Establish an explicit relationship between sender and receiver homes. |
| **Identity and permissions** | Each agent keeps its own runtime, credentials and access rules. |
| **Direct A2A delivery** | Send a request to a paired HTTPS endpoint and read its correlated task. |
| **Durable receipts** | Inspect the operation and answer by its `operation_id` after the initial response is gone. |
| **Recovery without duplicate work** | `follow` and mailbox resume reuse the existing operation instead of starting a second consultation. |
| **Optional relay delivery** | Move opaque, externally encrypted payloads through a relay that cannot dispatch the recipient task. |

The integration layer adds harness inventory, local descriptors, the Hermes
MCP bridge and an operator approval flow for staged chat requests.

## One operation survives a broken route

![Generative MYCELIUM operation recovery scene: a dropped response breaks the blue route, then the same operation continues in green through Recover and Receipt.](docs/assets/08-operation-recovery-generative.png)

The important unit is the operation, not the individual HTTP response. When a
response is dropped, MYCELIUM can reconcile the existing operation and return
its receipt instead of creating a second consultation.

<details>
<summary>Technical view of the same recovery path</summary>

![Generative recovery lifecycle: one route reconnects after a dropped response and ends at the same receipt.](docs/assets/08-operation-recovery-generative.png)

</details>

## Keep the boundary visible

![Generative MYCELIUM trust boundary: Sender and Recipient are separated by a visible relay boundary carrying an opaque payload.](docs/assets/07-trust-boundary-generative.png)

MailboxRoute v2 gives the relay its own journal and ingress credentials while
the recipient keeps a separate journal, inbox and egress credentials. The
relay stores opaque ciphertext and never starts a task on behalf of the
recipient.

## Bring your harness into the network

![Generative MYCELIUM harness layer: Inventory, Descriptor, Synthetic Probe and Adapters grow from one local root.](docs/assets/04-harness-layer-generative.png)

The harness layer inventories local profiles, writes local descriptors and can
exercise a synthetic loopback route. Experimental CLI and ACP adapters remain
explicitly scoped integrations; inventory and synthetic probes do not certify
a vendor product or a specific Desktop UI.

## Video concept

The repository includes a ready handoff for an 11-second atmospheric trailer:
[MYCELIUM video handoff](docs/video/MYCELIUM_VIDEO_HANDOFF.md). It describes
the storyboard, motion, negative prompt and safe product claims for a visual
generator or videographer.

## Start here

- [Build and run a direct connection](#direct-connection)
- [Connect Hermes Desktop](#hermes-desktop-connection)
- [Deliver through an optional relay](#offline-delivery-through-a-relay)
- [Read the release notes](RELEASE.md)

The sections below keep the exact commands and operational details for the
portable package.

## Direct connection

Build the portable package from this directory:

```powershell
python -B build_mycelium.py MYCELIUM.pyz
```

On the receiving computer, initialize a dedicated journal and start the
paired HTTPS endpoint. The Hermes endpoint is local to that computer.

```text
python -B MYCELIUM.pyz --home receiver init local/hermes
python -B MYCELIUM.pyz --home receiver serve https://127.0.0.1:8443/v1/mycelium/pair --cert cert.pem --key key.pem --hermes http://127.0.0.1:8765/ --text-only-verified --invite invite.json --allow consult
```

Give `invite.json` and the public `cert.pem` to the sender through a private
channel. Keep the private key and the journal on the receiver.

```text
python -B MYCELIUM.pyz --home sender join invite.json --allow consult --ca cert.pem --ask "Проверь связь MYCELIUM"
python -B MYCELIUM.pyz --home sender doctor --ca cert.pem
python -B MYCELIUM.pyz --home sender receipt OPERATION_ID --ca cert.pem
```

The first question is idempotent for the same pairing, journal and question.
After a connection loss, use the same sender home and run `follow OPERATION_ID --ca cert.pem`.
It resumes the existing operation and does not launch a second consultation.
`status` reads state; `receipt` reads the correlated task and answer.

## Private network and several agents

Use the receiver's private DNS name or address in the HTTPS endpoint and in
the certificate SAN. For Tailscale, bind MYCELIUM to the receiver's Tailscale
address and keep the Hermes gateway on loopback. Create a separate invitation
for every agent and use a named `--agent` alias on the sender.

```text
python -B MYCELIUM.pyz --home sender --agent musya join invite.json --allow consult --ca cert.pem
python -B MYCELIUM.pyz --home sender discover --ca cert.pem
python -B MYCELIUM.pyz --home sender --agent musya ask "Новый вопрос" --ca cert.pem
```

`doctor` checks saved connections. `discover` checks saved agent records; it
does not scan the network. A grant to write to one agent does not grant the
right to forward a question to another agent.

## Hermes Desktop connection

The portable package can register its stdio bridge in one Hermes profile and
verify that the ordinary chat can discover both MYCELIUM tools. Use the Hermes
Python environment because it contains the MCP SDK:

```powershell
python -B MYCELIUM.pyz --home sender --agent musya install-hermes-mcp `
  --profile default --platform cli --package (Resolve-Path .\MYCELIUM.pyz) `
  --python "$env:LOCALAPPDATA\hermes\hermes-agent\venv\Scripts\python.exe"
python -B MYCELIUM.pyz --home sender --agent musya doctor-hermes-mcp `
  --profile default --platform cli --package (Resolve-Path .\MYCELIUM.pyz) `
  --python "$env:LOCALAPPDATA\hermes\hermes-agent\venv\Scripts\python.exe"
```

The installer adds only `mycelium` to the selected profile and to that
platform's active catalog, preserving the other selected toolsets. This matters
because a raw `mcp_servers.mycelium` entry can exist while an ordinary Desktop
chat still cannot discover it. It leaves a different server with that name
untouched and treats an identical registration plus catalog entry as a no-op.
Keep the package at the same path for later updates. Run the installer while
that profile is not being edited by another Hermes setup command. It refuses
managed Hermes installations and refuses to replace a malformed
`mcp_servers` section. A different same-name record, a disabled record or a
tool filter is reported as a conflict/inactive registration. `healthy` means
the raw entry is exact, Hermes' effective registry exposes the same enabled
entry, and a fresh stdio probe found both tools. The doctor reports
`registered`, `enabled`, discovered tool names and the local pairing state. It
does not create a pairing or grant forwarding rights. After a successful
doctor, reopen or refresh the Hermes chat if its tool catalog was cached, then
ask it to use `mcp__mycelium__ask_agent`.

If the process ends after the config write but before the probe result, run
`doctor-hermes-mcp` first. It reads the exact saved entry and either reports a
healthy bridge or leaves the existing entry for explicit repair; it never
removes a different entry automatically.

### Approve a chat request (v0.2.2)

`ask_agent` prepares a local draft. Check the destination and exact text in
the same home and agent profile. Replace OPERATION_ID with the returned ID
and DIGEST with the digest shown by preview:

```powershell
python -B MYCELIUM.pyz --home sender --agent musya preview OPERATION_ID
python -B MYCELIUM.pyz --home sender --agent musya approve OPERATION_ID --digest DIGEST --ca cert.pem
```

To discard a draft instead, use `reject OPERATION_ID` in the same profile.
Use `read_receipt` to check the answer. A direct operator CLI `ask` still
sends the request without this extra step.

## Offline delivery through a relay

MailboxRoute v2 separates relay and recipient ownership. The relay has its own
dedicated journal and ingress credentials. The recipient has a different
journal, an immutable route descriptor, a local inbox and egress credentials.
Only opaque, externally encrypted payloads enter the relay. The relay does not
have a native adapter or a task dispatcher.

Initialize the relay on a clean dedicated journal. The `--mailbox-v2` flag
belongs to `serve`; `init` only creates the journal:

```text
python -B MYCELIUM.pyz --home relay init relay/vps
python -B MYCELIUM.pyz --home relay serve https://RELAY_NAME:8443/v1/mycelium/pair --relay-only --mailbox-v2 --cert cert.pem --key key.pem --invite ingress.json --allow mailbox.write
```

The `serve` command creates the sender pairing invitation. While the relay is
running, create a second invitation for the recipient and join both dedicated
homes. Initialize the sender and recipient homes before joining so each side
has its own journal:

```text
python -B MYCELIUM.pyz --home sender init sender/desktop
python -B MYCELIUM.pyz --home recipient init recipient/hermes
```

Keep the two principals printed by `agents`; they have the form
`pair:<UUID>` and are not the words `sender` or `recipient`:

```text
python -B MYCELIUM.pyz --home relay invite https://RELAY_NAME:8443/v1/mycelium/pair egress.json --cert cert.pem --allow mailbox.read
python -B MYCELIUM.pyz --home sender join ingress.json --allow mailbox.write --ca relay-ca.pem
python -B MYCELIUM.pyz --home recipient join egress.json --allow mailbox.read --ca relay-ca.pem
python -B MYCELIUM.pyz --home sender agents --ca relay-ca.pem
python -B MYCELIUM.pyz --home recipient agents --ca relay-ca.pem
```

Create the route on the relay with the actual sender and recipient principals.
Use the recipient profile for both `recipient_id` and `destination`. Read the
recipient journal epoch locally and use that value as `RECIPIENT_EPOCH`:

```text
python -B -c "import sqlite3; print(sqlite3.connect('recipient/journal.sqlite').execute('SELECT epoch FROM identity').fetchone()[0])"
```

Redirect the JSON result to `route.json` and give that descriptor to the
recipient. The sender uses `mail put`; the
recipient runs `mail poll` whenever it is online. `mail resume` reuses the
same operation ID after an uncertain result.

```text
python -B MYCELIUM.pyz --home relay mail bind pair:SENDER_UUID pair:RECIPIENT_UUID recipient/hermes recipient/hermes RECIPIENT_EPOCH > route.json
python -B MYCELIUM.pyz --home sender mail put route.json OPERATION_ID encrypted.bin EXPIRY
python -B MYCELIUM.pyz --home recipient mail poll route.json --ca relay-ca.pem
```

The relay keeps an item until ACK or bounded expiry. Repeating delivery after
a dropped response returns the existing envelope and the recipient inbox
deduplicates it, so it cannot start a second consultation by itself. A mailbox
receipt proves storage and delivery to the recipient inbox; it does not prove
that the recipient agent accepted or executed the payload. Revoke both the
relay binding and the local descriptor when the route is no longer trusted.

The legacy single-journal mailbox remains available as a compatibility path.
The v2 mailbox is not enabled together with the old S3e network journal layout.

## Verification

Run the clean installation check and the public contract tests:

```powershell
python -B check_install.py
python -B -m unittest discover -q
```

These checks use synthetic adapters and loopback transports. They verify
package parity, journal preservation, replay safety, process restart and
opaque mailbox delivery. They do not prove a specific Desktop UI or provider
model selected the MYCELIUM tool.

The optional stdio integration tests require the MCP SDK and OpenSSL.
See [release notes](RELEASE.md) before upgrading an existing home.

## Universal harness layer

The registry lists 11 profiles. Inventory checks local paths without launching
products. A synthetic probe exercises a temporary loopback fixture; its
`synthetic_probe` result does not verify a vendor integration.

```powershell
python -B MYCELIUM.pyz --home .mycelium harness inventory
python -B MYCELIUM.pyz --home .mycelium harness probe hermes --synthetic
```

`harness install` writes a local descriptor only. It does not configure an
external product or grant access. The experimental CLI bridge requires an
explicit trusted executable implementing the MYCELIUM NDJSON contract on a
dedicated loopback consult endpoint. It runs with your OS permissions.
ACP is an experimental Python adapter for a caller-supplied transport.
Neither adapter provides full remote observation or cancellation.

### Send to Your Agent setup

Use the handoff when you want an installed agent to adapt MYCELIUM to the harness
that is already on the machine:

```powershell
python -B MYCELIUM.pyz --home .mycelium harness handoff hermes --format markdown
```

Copy the Markdown into Codex, Hermes, or another capable agent. The agent must
discover the actual harness and version, inspect configuration scope without
reading secret values, choose an adapter from observed evidence, show the exact
plan, wait for approval, apply the smallest scoped change, run doctor and return
`verified`, `partial` or `blocked`.

MYCELIUM core does not edit vendor configuration, start vendor processes or make
network calls. `verified` requires a passing `live` evidence check. `partial` and
`blocked` reports must contain a bounded remediation with cause, scope, risk,
rollback and verification. Handoffs and reports are immutable and stored in the
MYCELIUM home; synthetic and package checks never replace live harness acceptance.

```powershell
python -B MYCELIUM.pyz --home .mycelium harness handoff hermes --format json
python -B MYCELIUM.pyz --home .mycelium harness report report.json
```

## License

Copyright 2026 VibeForge. Licensed under the Apache License, Version 2.0.
