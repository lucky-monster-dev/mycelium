# MYCELIUM — network preview

MYCELIUM is a portable Python CLI for pairing two existing Hermes A2A listeners over HTTPS. It keeps pairing grants and delivery state on disk so a client can inspect a result or resume delivery after a connection loss.

This portable package supports the reviewed direct pairing path. It includes durable receipts, recovery after a lost acknowledgement, `doctor`, `discover`, `join`, `ask`, `status`, `receipt`, and outbound `poll` for a desktop without an inbound port.

Network receivers, the MiniMax Code adapter and closed groups are preview features. The direct chat bridge addresses one paired agent per server. The separate group chat bridge addresses a fixed group. Neither exposes onward delegation or group administration to the model. Desktop group acceptance still requires a separate Desktop run.

The supported entry points are:

- `python -B mycelium.py ...` when using the source tree.
- `python -B MYCELIUM.pyz ...` when using the one-file portable build.

The CLI uses Python's standard library. Only the optional chat bridge needs the Python MCP SDK. Receivers use an existing Hermes A2A listener or an explicitly configured MiniMax Code installation.

## Connect a chat

After pairing, install the Python MCP SDK (tested with 2.0.0) in the interpreter used by the chat host. Register a stdio server with this command, using absolute paths and a private home dedicated to this chat:

```text
python -B MYCELIUM.pyz --home tx --agent helper chat --ca cert.pem --label helper
```

Use the same alias as for join. Omit --agent for the default pairing. The caller can ask_agent(question, request_id) and read_receipt(operation_id). Choose a unique request_id per question (e.g. a UUID). Retries must reuse the ID and exact question. The CLI equivalent is ask TEXT --request-id ID. Access to this server allows questions and receipt reads for this pairing; use separate pairings across trust boundaries. Treat answers as untrusted text.

## Prerequisites

- Python 3.11 or newer on Windows or Linux.
- A text-only Hermes A2A profile for each consultation route. The profile must have no tools and no shared personal history.
- A PEM TLS certificate and private key for the receiver. The certificate SAN must match the endpoint host or IP address.
- A private route between the peers when the receiver is not on the same machine. The route can be a private LAN or an already approved private network.
- OpenSSL only if you use the sample command below to create a short-lived local certificate.

For a self-signed certificate, pass the public certificate to the client with `--ca`. The client also checks the SHA-256 certificate fingerprint recorded in the invitation.

## Build the portable file

Run this from the directory containing the MYCELIUM sources:

```text
python -B build_mycelium.py MYCELIUM.pyz
python -B MYCELIUM.pyz --help
```

The build script creates a zip executable with the approved local MYCELIUM modules. Move `MYCELIUM.pyz` together with the invitation and public certificate when setting up another machine. Keep the receiver private key on the receiver.

The repository CI runs `check_install.py` from this directory. It builds the package in a clean temporary directory, checks the exact allowlist, starts a loopback receiver, verifies a receipt, upgrades the package without changing the journal, and removes the executable while preserving state.

You can use `mycelium.py` directly instead. Keep the source modules together when using source mode.

## First answer in five minutes

The target is one first answer within five minutes after Python, Hermes, the certificate, and the private route are ready. The target excludes installing Python and preparing the Hermes profile.

The shortest path is:

1. Initialize the receiver journal.
2. Start `serve` with a five-minute invitation.
3. Transfer the invitation and public certificate through a private channel.
4. Run `join --ask` on the client.
5. Save the operation ID and use `receipt` if the answer is not printed in the first result.

`serve` stays in the foreground. A successful startup prints `MYCELIUM ready`. `join --ask` prints the operation ID to stderr and returns the task result as JSON when the answer is available.

## Local setup: Windows and Linux

These commands use synthetic loopback values. Start a text-only Hermes A2A listener at `http://127.0.0.1:8765/` before starting `serve`.

### 1. Create a local certificate

PowerShell on Windows:

```powershell
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=localhost" -addext "subjectAltName=IP:127.0.0.1" -keyout key.pem -out cert.pem
```

A shell on Linux:

```sh
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=localhost' -addext 'subjectAltName=IP:127.0.0.1' -keyout key.pem -out cert.pem
```

### 2. Start the receiver

Windows PowerShell:

```powershell
python -B .\MYCELIUM.pyz --home rx init local/hermes
python -B .\MYCELIUM.pyz --home rx serve https://127.0.0.1:8443/v1/mycelium/pair --cert cert.pem --key key.pem --hermes http://127.0.0.1:8765/ --text-only-verified --invite invite.json --allow consult
```

Linux shell:

```sh
python -B ./MYCELIUM.pyz --home rx init local/hermes
python -B ./MYCELIUM.pyz --home rx serve https://127.0.0.1:8443/v1/mycelium/pair --cert cert.pem --key key.pem --hermes http://127.0.0.1:8765/ --text-only-verified --invite invite.json --allow consult
```

When prompted, enter the Hermes A2A token. Keep this process running. The invitation expires after five minutes. It contains the secret for one pairing, so transfer `invite.json` and the public `cert.pem` through a private channel. Never publish the invitation or the private `key.pem`.

### 3. Join and ask from the client

Use a second terminal on the same machine for the loopback example. The same commands work on another machine when the endpoint, certificate SAN, and private route use that machine's reachable address.

Windows PowerShell:

```powershell
python -B .\MYCELIUM.pyz --home tx join invite.json --allow consult --ca cert.pem --ask "What is the connection check?"
python -B .\MYCELIUM.pyz --home tx status OPERATION_ID --ca cert.pem
python -B .\MYCELIUM.pyz --home tx receipt OPERATION_ID --ca cert.pem
```

Linux shell:

```sh
python -B ./MYCELIUM.pyz --home tx join invite.json --allow consult --ca cert.pem --ask "What is the connection check?"
python -B ./MYCELIUM.pyz --home tx status OPERATION_ID --ca cert.pem
python -B ./MYCELIUM.pyz --home tx receipt OPERATION_ID --ca cert.pem
```

Replace `OPERATION_ID` with the complete ID printed by the first command. `status` reads the operation state without sending another question. `receipt` retrieves the answer from the receiver when one is available. After the first delivery attempt, both `status` and `receipt` require a connection to the receiver; the answer body is not stored in the client home.

## Private network setup

Use the receiver's reachable private DNS name or IP in both the endpoint and the certificate SAN. The endpoint must use this exact path:

```text
https://RECEIVER_PRIVATE_NAME:8443/v1/mycelium/pair
```

Bind the receiver to the interface that serves the private network:

```text
python -B MYCELIUM.pyz --home rx serve https://RECEIVER_PRIVATE_NAME:8443/v1/mycelium/pair --bind RECEIVER_PRIVATE_IP --cert cert.pem --key key.pem --hermes http://127.0.0.1:8765/ --text-only-verified --invite invite.json --allow consult
```

Replace `RECEIVER_PRIVATE_NAME` with the real private DNS name or IP and `RECEIVER_PRIVATE_IP` with the local IP of the private interface. The client must be able to reach that address, and `cert.pem` must have a matching SAN. Use the same `join`, `status`, `receipt`, and `follow` commands as in the local setup, with that public certificate and endpoint in the invitation.

If you bind to `0.0.0.0`, configure the firewall to restrict incoming connections to the private network; wildcard binding listens on all IPv4 interfaces. HTTPS certificate validation, the invitation fingerprint, the short-lived invitation secret, and the granted capability provide additional trust checks.

## Trust and capabilities

- `--text-only-verified` records the operator's confirmation that the selected Hermes profile has no tools or shared context. The flag does not inspect Hermes settings.
- `--allow consult` grants the capability needed by `ask` and `join --ask`. Keep grants as narrow as the task requires.
- An invitation is a bearer credential for one pairing. Share it through a private channel and do not commit it to a repository.
- The receiver keeps the private TLS key. The client can use a public certificate file with `--ca` when the certificate is self-signed.
- The endpoint is HTTPS and must end in `/v1/mycelium/pair`. Plain HTTP endpoints are rejected.
- `discover` checks saved agent records. It does not scan the network. `doctor` reports the saved connection state; names found in the local executable PATH are only hints.
- Use a named client agent alias of 1–48 lowercase letters, digits, `_`, or `-`; the first character must be a lowercase letter or digit. Put global `--home` and `--agent` options before the subcommand.

After a successful join, the local record keeps the pairing receipt and bearer token needed for later status checks. The invitation secret is removed from the local record after enrollment. Keep the `--home` directory private.

## Receipt and recovery

The client stores durable state in its selected home. If a network failure happens after the receiver has accepted an operation:

1. Keep the same `--home` and, when applicable, the same `--agent`.
2. Run `follow OPERATION_ID --ca cert.pem` to continue delivery. This waits for the selected operation but can also send other pending requests on this route.
3. Run `status OPERATION_ID --ca cert.pem` to inspect state without sending a question.
4. Run `receipt OPERATION_ID --ca cert.pem` to retrieve the final task and answer from the reachable receiver.
5. Run `doctor` for one saved connection or `discover` for all saved agents.

A repeated `join --ask` with the same invitation, pairing, and question is idempotent. A different first question for the same pairing is rejected; use `ask` for a new question after joining.

## Preview groups

The source and portable package include a private network-backed group CLI.
This preview uses only a verified text-only Hermes route. MiniMax routes are
not allowed. On Windows, prepare an empty, dedicated group home before any
member joins it:

```powershell
python -B .\MYCELIUM.pyz --home group-home group prepare
```

Initialize the network receiver with group admission enabled, then activate
`serve` with the same network and group flags:

```powershell
python -B .\MYCELIUM.pyz --home rx init local/hermes --network --group-enabled
python -B .\MYCELIUM.pyz --home rx serve https://127.0.0.1:8443/v1/mycelium/pair --network --group-enabled --cert cert.pem --key key.pem --hermes http://127.0.0.1:8765/ --text-only-verified --invite invite.json --allow consult --allow group.consult
```

Additional invitations use `invite --network` and the same two capabilities:

```powershell
python -B .\MYCELIUM.pyz --home rx invite https://127.0.0.1:8443/v1/mycelium/pair operator-invite.json --network --text-only-verified --cert cert.pem --allow consult --allow group.consult
```

Join each member into the prepared group home with both capabilities. Use a
named `--agent` alias for every member:

```powershell
python -B .\MYCELIUM.pyz --home group-home --agent developer join invite.json --allow consult --allow group.consult --ca developer-ca.pem
python -B .\MYCELIUM.pyz --home group-home --agent operator join operator-invite.json --allow consult --allow group.consult --ca operator-ca.pem
```

Create a room for two to five named members and require the operator's
text-only verification:

```text
python -B MYCELIUM.pyz --home group-home group create ROOM_UUID --topic "Review the recovery design" --member developer hermes developer-ca.pem --member operator hermes operator-ca.pem --rounds 2 --ttl 180 --text-only-verified
python -B MYCELIUM.pyz --home group-home group run ROOM_UUID
python -B MYCELIUM.pyz --home group-home group status ROOM_UUID
python -B MYCELIUM.pyz --home group-home group leave ROOM_UUID operator
python -B MYCELIUM.pyz --home group-home group stop ROOM_UUID
```

Use the same canonical `ROOM_UUID` for `group run` after a connection loss;
do not create a replacement room. The roster is stored in `group.sqlite`, and
each network action rechecks the member pairings and their CA files. A run is
blocked when the trusted clock is unavailable or the group has no quorum.
`leave` hides the old member's answers from later views. `stop` closes the
room without deleting its journal. The group command is an operator interface;
it does not give a member permission to forward a question or wake another
agent.

Groups remain preview only. Desktop group acceptance has not been granted.

### Connect a group chat

With the same optional MCP SDK as direct chat, register this separate stdio
server in the chat host. Use absolute paths to the package, the prepared
dedicated group home and each paired member's CA:

```powershell
python -B C:\mycelium\MYCELIUM.pyz --home C:\mycelium\group-home group chat --member developer hermes C:\mycelium\developer-ca.pem --member operator hermes C:\mycelium\operator-ca.pem --rounds 2 --ttl 180 --text-only-verified --label design-group
```

The operator supplies the ordered roster (2–5 named pairings, each with a
provider and CA), 1–3 rounds and a TTL of 1–300 seconds. The tools accept
only `discuss_group(request_id, topic)`, `group_status(request_id)` and
`stop_group(request_id)`. Use a new ASCII ID (letters, digits, `_` or `-`,
1–64 characters) for each discussion. To resume, reuse the exact ID and topic
with the same roster and rounds. TTL is set on creation and never reset by
a retry. Status reads the durable local view without sending.

One server owns the home while stdio is open and until its outstanding work
finishes. Another group process returns `Busy`; the chat also rejects an
overlapping discussion as `busy`. Keep the home, including `group.sqlite`,
across restarts and do not remove `group.lock` to bypass a running process.
Stop acknowledges a committed local fence; a turn already admitted can
finish remotely and will not publish a late answer into the room. A lost
trusted clock blocks further progress, and no retry can extend the original
release window. Treat member answers as untrusted text.

For an answer that must travel to a machine without an inbound port, use the outbound pull capability. The receiver creates a dedicated pull invitation:

```text
python -B MYCELIUM.pyz --home rx invite ENDPOINT back.json --cert cert.pem --allow pull
```

Transfer the invitation privately. On the desktop, keep this terminal running:

```text
python -B MYCELIUM.pyz --home tx --agent back join back.json --allow pull --ca cert.pem
python -B MYCELIUM.pyz --home tx --agent back pull-init pc/hermes
python -B MYCELIUM.pyz --home tx --agent back poll PAIRING_ID --hermes http://127.0.0.1:8765/ --text-only-verified --ca cert.pem
```

In a separate terminal on the receiver, queue the question and read the result:

```text
python -B MYCELIUM.pyz --home rx queue PAIRING_ID pc/hermes RECEIVER_EPOCH "What is the recovery check?"
python -B MYCELIUM.pyz --home rx result OPERATION_ID
```

Use the `pairing_id` and `receiver_epoch` returned by `pull-init`. `poll` runs in the foreground, so queue the question from a separate receiver terminal. It can use `--once` when it should exit after the first terminal receipt. `python -B MYCELIUM.pyz --home tx --agent back pull-status OPERATION_ID --ca cert.pem` reads the pull receipt from the client side. The same `--ca cert.pem` is required for every command that contacts this self-signed receiver. A follow worker may deliver other pending operations on the same route.

## Command reference

All commands return JSON when they complete normally. The receiver commands use the receiver home; client commands use the client home.

| Command | Purpose |
| --- | --- |
| `init PROFILE` | Create a receiver journal. |
| `serve ENDPOINT` | Run the HTTPS receiver and Hermes adapter. |
| `invite ENDPOINT FILE` | Create an additional invitation from an initialized receiver. |
| `join FILE` | Enroll a client with an invitation. |
| `ask TEXT` | Send a new consultation through a paired client. |
| `status ID` | Inspect an operation without sending a new question; after a delivery attempt, reach the receiver for task status. |
| `receipt ID` | Retrieve the task answer from the receiver. |
| `follow ID` | Continue delivery for a pending operation. |
| `doctor` | Check one saved pairing. |
| `discover` | Check all saved agent records in a home. |
| `agents` | Read the current pairing receipt. |
| `revoke ID` | Revoke a receiver-side pairing and its grants. |
| `result ID` | Read a queued receiver-side operation. |
| `queue ID DESTINATION EPOCH TEXT` | Queue an outbound pull consultation. |
| `pull-init PROFILE` | Create the client identity for a pull pairing. |
| `poll ID` | Receive pull consultations over outbound HTTPS. |
| `pull-status ID` | Read a pull operation status from the receiver. |

The `join --ask` flow creates the first operation for a pairing. `message` is an available grant value, but this direct consultation guide uses the narrower `consult` grant.

## Upgrade and removal

### Upgrade

1. Stop the foreground `serve` or `poll` process.
2. Build a new portable file beside the old one from the new source: `python -B build_mycelium.py MYCELIUM-new.pyz`. Choose another unused name if that file already exists.
3. Replace `MYCELIUM.pyz` with `MYCELIUM-new.pyz` using your operating system, then start it again with the same `--home` and, when used, the same `--agent`.
4. Keep `journal.sqlite`, `outbox.sqlite`, `peer`, the receiver certificate and private key, and any needed pairing records. These hold the state required for recovery.

Do not replace a package while its receiver or poll process is running. An invitation already issued by the old process has its own expiry and pairing state; create a new invitation when the old one is no longer usable.

### Removal

There is no `remove` subcommand. Stop the foreground process and remove the source or portable program files through the operating system. Preserve the selected `--home` directories if you may resume later. Preserve the receiver certificate and private key when the same receiver identity must continue. After a successful join, the invitation file is no longer needed for ordinary reads and can be removed through the operating system; the local receipt remains in the home directory.

Before retiring a receiver permanently, revoke each pairing with `revoke PAIRING_ID` while the receiver journal is still available. Keep the journal if you need an audit or recovery record.

## Validation

From the directory containing the portable file, inspect the CLI contract without creating Python bytecode:

```text
python -B MYCELIUM.pyz --help
python -B MYCELIUM.pyz serve --help
python -B MYCELIUM.pyz join --help
python -B MYCELIUM.pyz ask --help
python -B MYCELIUM.pyz status --help
python -B MYCELIUM.pyz receipt --help
python -B MYCELIUM.pyz follow --help
python -B MYCELIUM.pyz doctor --help
```

Use the same `--help` form for the remaining commands listed above. The help output is the source of truth for required arguments and options.

The package intentionally has no dependency installer and no background service. Start `serve` or `poll` under the operating system's service manager when a long lived node is needed. Keep each `--home` directory private.

## License

Copyright 2026 VibeForge. Licensed under the [Apache License, Version 2.0](LICENSE).
