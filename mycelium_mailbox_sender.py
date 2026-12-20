"""Durable sender-side client for MailboxRoute v2.

The sender records an operation before the remote Put. A retry reuses the same
operation ID and ciphertext, so an uncertain transport result cannot create a
second envelope or a second downstream effect.
"""

import base64
import math
from uuid import UUID

from mycelium_mailbox_v2 import MAX_TTL, MailboxRouteV2Inbox, MailboxRouteV2Relay
from mycelium_protocol import RpcError, valid_id
from mycelium_store import Journal


SENDER_STATEMENTS = (
    """CREATE TABLE IF NOT EXISTS mailbox_v2_outbox (
        binding_id TEXT NOT NULL,
        operation_id TEXT NOT NULL,
        ciphertext BLOB NOT NULL,
        envelope_version TEXT NOT NULL,
        expires_at REAL NOT NULL,
        state TEXT NOT NULL CHECK(state IN ('queued','accepted','failed')),
        mailbox_id TEXT,
        envelope_digest TEXT,
        last_error TEXT,
        created_at REAL NOT NULL,
        updated_at REAL NOT NULL,
        PRIMARY KEY (binding_id, operation_id)
    )""",
)


class MailboxRouteV2Sender:
    def __init__(self, journal, rpc, descriptor, sender_principal):
        if type(journal) is not Journal or not hasattr(rpc, 'call'):
            raise ValueError('Mailbox v2 sender requires a Journal and RPC client')
        MailboxRouteV2Inbox._validate_descriptor(descriptor)
        if descriptor['sender_principal'] != sender_principal:
            raise RpcError(-32050, 'Mailbox v2 sender credential does not match route')
        self.journal = journal
        self.rpc = rpc
        self.descriptor = dict(descriptor)
        self.sender_principal = sender_principal
        with journal.transaction() as connection:
            if connection.execute("SELECT 1 FROM sqlite_master WHERE name IN "
                                  "('mailbox_v2_bindings','mailbox_v2_local_routes')").fetchone():
                raise ValueError('Use a separate sender journal')
            for statement in SENDER_STATEMENTS:
                connection.execute(statement)

    def resume(self, operation_id):
        with self.journal.transaction() as connection:
            row = connection.execute("""SELECT * FROM mailbox_v2_outbox WHERE binding_id=?
                AND operation_id=?""", (self.descriptor['binding_id'], operation_id)).fetchone()
        if row is None:
            raise RpcError(-32001, 'Unknown mailbox operation')
        return self.put(operation_id, row['ciphertext'], row['expires_at'], row['envelope_version'])

    def put(self, operation_id, ciphertext, expires_at, envelope_version='v1'):
        if not valid_id(operation_id):
            raise RpcError(-32602, 'Invalid operation ID')
        if type(ciphertext) not in (bytes, bytearray) or not ciphertext:
            raise RpcError(-32602, 'Invalid mailbox ciphertext')
        if type(expires_at) not in (int, float) or not math.isfinite(expires_at) or expires_at <= 0:
            raise RpcError(-32602, 'Invalid expiry')
        if not isinstance(envelope_version, str) or not envelope_version or len(envelope_version) > 32:
            raise RpcError(-32602, 'Invalid envelope version')
        data = MailboxRouteV2Relay._ciphertext(ciphertext)
        now = self.journal.clock()
        with self.journal.transaction() as connection:
            existing = connection.execute('''SELECT * FROM mailbox_v2_outbox
                WHERE binding_id=? AND operation_id=?''',
                (self.descriptor['binding_id'], operation_id)).fetchone()
            if existing is not None:
                if (bytes(existing['ciphertext']) != data or
                        existing['envelope_version'] != envelope_version or
                        float(existing['expires_at']) != float(expires_at)):
                    raise RpcError(-32009, 'Operation ID already has a different payload')
                if existing['state'] == 'accepted':
                    return dict(existing)
            else:
                if not now < expires_at <= now + MAX_TTL:
                    raise RpcError(-32602, 'Invalid new mailbox expiry')
                connection.execute('''INSERT INTO mailbox_v2_outbox
                    (binding_id,operation_id,ciphertext,envelope_version,expires_at,state,created_at,updated_at)
                    VALUES (?,?,?,?,?,'queued',?,?)''',
                    (self.descriptor['binding_id'], operation_id, data, envelope_version,
                     float(expires_at), now, now))
        params = {
            'binding_id': self.descriptor['binding_id'],
            'operation_id': operation_id,
            'ciphertext': base64.b64encode(data).decode('ascii'),
            'expires_at': float(expires_at),
            'envelope_version': envelope_version,
        }
        try:
            receipt = self.rpc.call('MailboxPutV2', params)
        except Exception as error:
            with self.journal.transaction() as connection:
                connection.execute('''UPDATE mailbox_v2_outbox SET state='failed',last_error=?,updated_at=?
                    WHERE binding_id=? AND operation_id=? AND state <> 'accepted' ''',
                    (type(error).__name__, self.journal.clock(), self.descriptor['binding_id'], operation_id))
            raise
        expected = MailboxRouteV2Inbox._digest(self.descriptor['descriptor_digest'], operation_id,
                                              envelope_version, float(expires_at), data)
        mid = receipt.get('mailbox_id') if isinstance(receipt, dict) else None
        try:
            if not isinstance(mid, str) or str(UUID(mid)) != mid:
                raise ValueError
        except ValueError:
            raise RpcError(-32603, 'Invalid MailboxPutV2 mailbox ID') from None
        if (receipt.get('binding_id') != self.descriptor['binding_id']
                or receipt.get('envelope_digest') != expected
                or receipt.get('expires_at') != float(expires_at)
                or receipt.get('state') not in ('pending', 'issued', 'acked', 'expired', 'tombstoned')):
            raise RpcError(-32603, 'Malformed MailboxPutV2 receipt')
        with self.journal.transaction() as connection:
            current = connection.execute('''SELECT * FROM mailbox_v2_outbox
                WHERE binding_id=? AND operation_id=?''',
                (self.descriptor['binding_id'], operation_id)).fetchone()
            if current['state'] == 'accepted':
                return dict(current)
            connection.execute('''UPDATE mailbox_v2_outbox SET state='accepted', last_error=NULL, mailbox_id=?,
                envelope_digest=?, updated_at=? WHERE binding_id=? AND operation_id=?''',
                (receipt.get('mailbox_id'), receipt.get('envelope_digest'), self.journal.clock(),
                 self.descriptor['binding_id'], operation_id))
            return dict(connection.execute('''SELECT * FROM mailbox_v2_outbox
                WHERE binding_id=? AND operation_id=?''',
                (self.descriptor['binding_id'], operation_id)).fetchone())


__all__ = ['MailboxRouteV2Sender']
