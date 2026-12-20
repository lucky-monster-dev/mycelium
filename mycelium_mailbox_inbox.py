"""Recipient-side durable dedupe for opaque mailbox envelopes."""

from uuid import UUID

from mycelium_mailbox import MAX_ITEM_CIPHERTEXT
from mycelium_protocol import RpcError, valid_id
from mycelium_store import Journal


INBOX_SCHEMA = """
CREATE TABLE IF NOT EXISTS mailbox_inbox (
    relay_identity TEXT NOT NULL,
    mailbox_id TEXT NOT NULL,
    binding_id TEXT NOT NULL,
    sender TEXT NOT NULL,
    recipient TEXT NOT NULL,
    destination TEXT NOT NULL,
    receiver_epoch TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    envelope_version TEXT NOT NULL,
    ciphertext BLOB NOT NULL,
    envelope_digest TEXT NOT NULL,
    delivery_receipt TEXT NOT NULL,
    received_at REAL NOT NULL,
    PRIMARY KEY (relay_identity, mailbox_id)
)
"""


class MailboxInbox:
    def __init__(self, journal, relay_identity):
        if not isinstance(journal, Journal) or not isinstance(relay_identity, str) or not relay_identity:
            raise ValueError('Mailbox inbox requires a Journal and relay identity')
        self.journal = journal
        self.relay_identity = relay_identity
        with journal.transaction() as connection:
            if connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='mailbox_bindings'").fetchone() is None:
                raise ValueError('Mailbox inbox requires an installed mailbox route allowlist')
            connection.execute(INBOX_SCHEMA)

    def accept(self, envelope):
        required = ('mailbox_id', 'binding_id', 'sender', 'recipient', 'destination',
                    'receiver_epoch', 'operation_id', 'envelope_version', 'ciphertext',
                    'envelope_digest', 'delivery_receipt')
        if not isinstance(envelope, dict) or any(key not in envelope for key in required):
            raise RpcError(-32602, 'Malformed mailbox envelope')
        self._validate_envelope(envelope)
        if (envelope['destination'] != self.journal.profile
                or envelope['receiver_epoch'] != self.journal.epoch):
            raise RpcError(-32050, 'Mailbox envelope targets a different receiver generation')
        data = bytes(envelope['ciphertext'])
        with self.journal.transaction() as connection:
            binding = connection.execute('''SELECT 1 FROM mailbox_bindings b
                JOIN pairings ps ON ps.pairing_id=b.pairing_sender
                JOIN pairings pr ON pr.pairing_id=b.pairing_recipient
                WHERE b.binding_id=? AND b.principal_sender=? AND b.principal_recipient=?
                  AND b.destination=? AND b.receiver_epoch=? AND b.state='active'
                  AND ps.state='paired' AND pr.state='paired' ''',
                (envelope['binding_id'], envelope['sender'], envelope['recipient'],
                 self.journal.profile, self.journal.epoch)).fetchone()
            if binding is None:
                raise RpcError(-32050, 'Mailbox envelope is not allowed on this route')
            existing = connection.execute(
                'SELECT * FROM mailbox_inbox WHERE relay_identity=? AND mailbox_id=?',
                (self.relay_identity, envelope['mailbox_id'])).fetchone()
            if existing is not None:
                if any(existing[key] != (data if key == 'ciphertext' else envelope[key])
                       for key in required):
                    raise RpcError(-32009, 'Mailbox envelope identity conflict')
                return dict(existing)
            connection.execute('''INSERT INTO mailbox_inbox
                (relay_identity, mailbox_id, binding_id, sender, recipient, destination,
                 receiver_epoch, operation_id, envelope_version, ciphertext, envelope_digest,
                 delivery_receipt, received_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)''',
                (self.relay_identity, envelope['mailbox_id'], envelope['binding_id'], envelope['sender'],
                 envelope['recipient'], envelope['destination'], envelope['receiver_epoch'],
                 envelope['operation_id'], envelope['envelope_version'], data, envelope['envelope_digest'],
                 envelope['delivery_receipt'], self.journal.clock()))
            return dict(connection.execute(
                'SELECT * FROM mailbox_inbox WHERE relay_identity=? AND mailbox_id=?',
                (self.relay_identity, envelope['mailbox_id'])).fetchone())

    @staticmethod
    def _validate_envelope(envelope):
        text_fields = ('sender', 'recipient', 'destination', 'receiver_epoch',
                       'envelope_version', 'envelope_digest', 'delivery_receipt')
        if any(not isinstance(envelope[field], str) or not envelope[field]
               or len(envelope[field]) > 256 for field in text_fields):
            raise RpcError(-32602, 'Malformed mailbox envelope')
        if (not isinstance(envelope['mailbox_id'], str)
                or not _canonical_uuid(envelope['mailbox_id'])
                or not isinstance(envelope['binding_id'], str)
                or not _canonical_uuid(envelope['binding_id'])
                or not valid_id(envelope['operation_id'])):
            raise RpcError(-32602, 'Malformed mailbox envelope')
        ciphertext = envelope['ciphertext']
        if (type(ciphertext) not in (bytes, bytearray)
                or not ciphertext or len(ciphertext) > MAX_ITEM_CIPHERTEXT):
            raise RpcError(-32602, 'Invalid mailbox ciphertext')


def _canonical_uuid(value):
    try:
        return str(UUID(value)) == value
    except (ValueError, AttributeError):
        return False


__all__ = ['MailboxInbox']
