# MYCELIUM v0.2 release checklist

This release contains the portable direct agent network and MailboxRoute v2.

## Included

- Direct HTTPS pairing with durable operation IDs, receipts and recovery.
- Separate agent identities, capabilities, revoke and discovery/doctor CLI.
- MailboxRoute v2 with distinct relay and recipient journals.
- Immutable route descriptors, separate mailbox write/read/ack credentials,
  opaque ciphertext and bounded TTL.
- Poll/ACK recovery, durable inbox deduplication and process-boundary recovery.
- Public clean-install and contract checks for Windows and Ubuntu.

## Verified before publication

- Source/artifact parity from the strict 27-module allowlist.
- `check_install.py` from a clean temporary install directory.
- Project source suite recorded on 19 December 2026: 413 passed, 3 skipped;
  the public checkout independently reproduces the contract suite below.
- Public mailbox/node/process/Hermes MCP contract suite: 72 tests, 1 expected skip.
- Process-boundary persistence: after Put, fresh processes reopened the same
  relay Journal, delivered the same envelope, completed ACK and left the next
  poll empty.
- The public regression test exercises durable Journal recovery directly; it
  does not claim a restart of a running HTTP relay service and does not replace
  the live HTTPS/Tailscale transport gate.
- Project transport gate recorded on 19 December 2026: Windows ↔ VPS opaque
  payload over Tailscale with separate relay and recipient journals,
  dropped-response resume, deduplication and revoke.
- Fresh independent read-only review: approve with notes; no actionable code
  defects remained after the malformed-envelope fix and process-boundary test.

## External boundaries

The live Desktop/MiniMax boundary is accepted. After the Hermes active-catalog
fix, a new ordinary Hermes Desktop chat selected MYCELIUM through the paired
bridge and returned the exact marker `MYCELIUM-DESKTOP-MINIMAX-OK` from MiniMax.
The route used one confirmed MYCELIUM call. This evidence covers tool discovery,
pairing, network delivery and provider execution for the tested profile.

The release also does not claim that a mailbox receipt means consultation
execution. It means the opaque envelope reached the recipient inbox. A later
worker or agent policy decides whether and how to process it.

## Patch publication

The GitHub repository already contains the v0.2 release. The remaining patch
publication carries the Hermes active-catalog fix and its contract test:

1. Run `python -B check_install.py` and the public contract tests.
2. Review the staged tree for credentials, invitations, certificates, journals,
   local paths and private harnesses.
3. Build `MYCELIUM-v0.2.1-portable.pyz` and record its SHA-256.
4. Create the patch commit and tag, wait for both GitHub Actions jobs, and
   attach the package and checksum file to the patch release.

Copyright 2026 VibeForge. Apache-2.0.
