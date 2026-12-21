# MYCELIUM v0.2.2

The MCP chat bridge now prepares an outbound request for local approval.
Review the recipient and text with `preview`, then use `approve --digest`
or `reject`. Direct CLI requests continue to send immediately.

- A2A replies include optional task correlation for follow-up requests.
- Inventory covers 11 harness profiles without launching applications.
  Synthetic checks exercise MYCELIUM locally, not the vendor products.
- The strict CLI and ACP adapters are experimental start-only integrations.
  An ambiguous outcome needs reconciliation before another attempt.
  The release does not certify third-party apps or include a GUI.

## Upgrade

Stop processes using the home and back up the entire home and old package
before opening it with this version. The journal and outbox schemas change
on upgrade. Review previously unsent drafts before dispatch. To roll back,
stop the new version and restore the matching package and home together.
Reconcile in-flight requests with the receiver before retrying.

Verify the portable download against SHA256SUMS.txt. Use Python 3.11+
and keep the filename and path expected by your existing MCP registration.
For source builds and examples see [README.md](README.md).
