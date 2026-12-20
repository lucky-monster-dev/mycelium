# MYCELIUM

MYCELIUM is a direct agent-to-agent network. An agent keeps its own runtime,
identity and permissions; MYCELIUM supplies pairing, durable receipts,
recovery and optional relay delivery. A relay stores opaque ciphertext and
never starts a task on behalf of the recipient.

The v0.2 portable package supports Windows and Linux with Python 3.11+ and
has no third-party runtime dependency. The package is Apache-2.0 licensed.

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
python -B -m unittest -q test_mycelium_group_chat test_mycelium_mailbox_v2 test_mycelium_mailbox_cli test_mycelium_node test_mycelium_multiprocess
```

These checks use synthetic adapters and loopback transports. They verify
package parity, journal preservation, replay safety, process restart and
opaque mailbox delivery. They do not prove a specific Desktop UI or provider
model selected the MYCELIUM tool.

## Status

v0.2 publishes the portable direct CLI, MailboxRoute v2, the delivery worker,
and the clean-room checks. Live provider and Desktop acceptance are tracked
separately because a successful package test cannot stand in for a model
choosing a tool in its ordinary chat.

## License

Copyright 2026 VibeForge. Licensed under the Apache License, Version 2.0.
