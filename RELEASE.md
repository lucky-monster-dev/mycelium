# MYCELIUM v0.1 release checklist

This directory is the clean release candidate for the direct pairing CLI.

## Verified locally

- `python -B check_install.py` passes on Windows.
- The clean installer test builds the package from the allowlisted modules.
- The installer test compares every packaged module byte for byte with the
  source module, so a different Python version may change only ZIP compression.
- The loopback test accepts and reads one correlated receipt.
- Rebuilding and replacing the executable preserves the journal byte for byte.
- Removing the executable leaves the journal and marker in place.
- `.gitignore` excludes invitations, certificates, journals, logs, bytecode, and local packages.

## Before publication

- Include the Apache License, Version 2.0 (LICENSE) alongside the portable executable in each release. Retain the copyright notice: Copyright 2026 VibeForge.
- Run `check_install.py` on Linux and Windows in GitHub Actions.
- Review the staged tree and history for private paths, credentials, invitations, certificates, and test journals.
- Create the GitHub repository and publish the reviewed tree.
- Build a release asset and attach its SHA-256 checksum.

The GitHub repository must describe this v0.1 asset as direct pairing with
preview network, MiniMax, chat, and group commands. The public commands and
clean-room package checks are present; Desktop group acceptance, the ordinary
Desktop UI gate, and offline mailbox delivery remain separate acceptance work.

## Current candidate evidence

- Final portable candidate hash is recorded in the prepublish manifest beside
  this checklist after the last source change.
- Full Hermes suite after the terminal clock/TTL and stop-state fixes: 370
  tests, 23 expected skips.
- Windows Python 3.11 and Ubuntu WSL clean-room `check_install.py`: PASS.
- The Windows and Ubuntu builds matched byte for byte. The Windows HTTPS loopback check repeated the first question and retrieved the same receipt with one simulated provider call. After revocation, doctor reported access_denied.
- Independent final rereview after the terminal clock/TTL and stop-state fixes:
  no findings.
- Two text-only agents using the same model completed two rounds over HTTPS loopback with the packaged group CLI. Replaying the run created no new consultations. This check used a test adapter, not Desktop.
- The terminal group transaction rechecks trusted clock and TTL; expired or
  blocked runs reread status before returning, so a stale answer is not
  exposed. Root/public source and regression tests are byte-identical.
- Desktop group live acceptance passed in Hermes session
  `local-90719415bf16ff351aa56f7c25990a7c26a3a3f47d42613ff3251ac4f70740ba`.
  The MCP server executed `discuss_group` and `group_status`; two rooms reached
  `completed`, both rounds received two participant replies, and round two
  received the round-one history. One Desktop turn opened two different topics;
  this is a post-release orchestration UX issue, not a duplicate delivery of
  one operation.

## Prepublish candidate 18 December 2026

- Portable package: `MYCELIUM-v0.1-prepublish.pyz`
- Portable package SHA-256: `80be9a46bc778109300989aeec760b9bf2daf719e759cc2db6ee660ab1d464ac`
- Source/public room and group files are parity-checked; full Hermes suite: 370 tests, 23 expected skips.
- Windows Python 3.11 and Ubuntu WSL clean-room checks: PASS.
- Final independent rereview of terminal TTL/clock fencing and stop-state race: no findings.
- Desktop group acceptance is still a separate live gate; it was not claimed in this candidate.
