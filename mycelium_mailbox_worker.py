"""Inert mailbox delivery worker: Poll -> durable Inbox -> Ack.

The worker never creates a native task or calls a model. A lost ACK is safe:
the next poll replays the same envelope, the inbox returns its durable row,
and the ACK remains idempotent.
"""

import base64
import binascii

from mycelium_mailbox_inbox import MailboxInbox
from mycelium_mailbox_v2 import MailboxRouteV2Inbox
from mycelium_protocol import RpcError
from mycelium_store import Journal


class MailboxDeliveryWorker:
    def __init__(self, journal, rpc, relay_identity):
        if not isinstance(journal, Journal) or not hasattr(rpc, 'call'):
            raise ValueError('Mailbox delivery requires a Journal and RPC client')
        self.journal = journal
        self.rpc = rpc
        self.inbox = MailboxInbox(journal, relay_identity)

    def poll_once(self, sender):
        envelope = self.rpc.call('MailboxPoll', {'sender': sender})
        if envelope is None:
            return None
        envelope = self._decode_envelope(envelope)
        accepted = self.inbox.accept(envelope)
        ack = self.rpc.call('MailboxAck', {
            'sender': sender,
            'operation_id': envelope['operation_id'],
            'delivery_receipt': envelope['delivery_receipt'],
            'mailbox_id': envelope['mailbox_id'],
            'envelope_digest': envelope['envelope_digest'],
        })
        return {'envelope': accepted, 'ack': ack}

    @staticmethod
    def _decode_envelope(envelope):
        if not isinstance(envelope, dict) or not isinstance(envelope.get('ciphertext'), str):
            raise RpcError(-32602, 'Malformed mailbox RPC envelope')
        try:
            ciphertext = base64.b64decode(envelope['ciphertext'].encode('ascii'), validate=True)
        except (UnicodeEncodeError, binascii.Error):
            raise RpcError(-32602, 'Malformed mailbox RPC ciphertext') from None
        return dict(envelope, ciphertext=ciphertext)


class MailboxDeliveryWorkerV2:
    """Recipient-side v2 worker for a relay-owned route."""

    def __init__(self, journal, rpc, relay_identity, descriptor):
        if not isinstance(journal, Journal) or not hasattr(rpc, 'call'):
            raise ValueError('Mailbox v2 delivery requires a Journal and RPC client')
        self.rpc = rpc
        self.binding_id = descriptor['binding_id']
        self.inbox = MailboxRouteV2Inbox(journal, relay_identity)
        self.inbox.install_descriptor(descriptor)

    def poll_once(self):
        accepted = self.inbox.pending(self.binding_id)
        if accepted is None:
            envelope = self.rpc.call('MailboxPollV2', {'binding_id': self.binding_id})
            if envelope is None:
                return None
            encoded = envelope.get('ciphertext') if isinstance(envelope, dict) else None
            envelope = MailboxDeliveryWorker._decode_envelope(envelope)
            if (envelope.get('binding_id') != self.binding_id or
                    base64.b64encode(envelope['ciphertext']).decode('ascii') != encoded):
                raise RpcError(-32009, 'Invalid mailbox route response')
            accepted = self.inbox.accept(envelope)
        params = {k: accepted[k] for k in ('binding_id', 'mailbox_id', 'operation_id',
                                           'delivery_receipt', 'envelope_digest')}
        ack = self.rpc.call('MailboxAckV2', params)
        if (not isinstance(ack, dict) or ack.get('status') not in ('acked', 'ack_window_closed')
                or any(ack.get(k) != params[k] for k in ('mailbox_id', 'delivery_receipt', 'envelope_digest'))):
            raise RpcError(-32603, 'Invalid MailboxAckV2 receipt')
        self.inbox.forget_ack(self.binding_id, accepted['mailbox_id'])
        return {'envelope': accepted, 'ack': ack}


__all__ = ['MailboxDeliveryWorker', 'MailboxDeliveryWorkerV2']
