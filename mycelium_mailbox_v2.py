"""MailboxRoute v2 with separate relay and recipient ownership.

The relay owns opaque ciphertext, queue state, tombstones and relay ACL.
The recipient owns an immutable route descriptor and a durable local inbox.
This module deliberately does not create tasks or call native adapters.
"""

import hashlib
import math
from uuid import UUID, uuid4

from mycelium_protocol import EPOCH, PROFILE, RpcError, canonical_json, valid_id
from mycelium_store import Journal


MAX_TTL = 300
ACK_GRACE = 60
MAX_ITEM_CIPHERTEXT = 46 * 1024
MAX_LIVE_ITEMS = 2000
MAX_LIVE_CIPHERTEXT = 16 * 1024 * 1024
MAX_TOMBSTONES = 10000
MAX_TOMBSTONE_METADATA = 8 * 1024 * 1024

V2_STATEMENTS = (
    """CREATE TABLE IF NOT EXISTS mailbox_v2_bindings (
        binding_id TEXT PRIMARY KEY,
        relay_identity TEXT NOT NULL,
        sender_principal TEXT NOT NULL,
        recipient_principal TEXT NOT NULL,
        recipient_id TEXT NOT NULL,
        destination TEXT NOT NULL,
        receiver_epoch TEXT NOT NULL,
        descriptor_digest TEXT NOT NULL,
        state TEXT NOT NULL CHECK(state IN ('active', 'revoked')),
        created_at REAL NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS mailbox_v2_acl (
        binding_id TEXT NOT NULL,
        principal TEXT NOT NULL,
        capability TEXT NOT NULL CHECK(capability IN ('mailbox.write','mailbox.read','mailbox.ack')),
        state TEXT NOT NULL CHECK(state IN ('active', 'revoked')),
        PRIMARY KEY (binding_id, principal, capability),
        FOREIGN KEY (binding_id) REFERENCES mailbox_v2_bindings(binding_id)
    )""",
    """CREATE TABLE IF NOT EXISTS mailbox_v2_items (
        binding_id TEXT NOT NULL,
        mailbox_id TEXT PRIMARY KEY,
        sender_principal TEXT NOT NULL,
        recipient_id TEXT NOT NULL,
        destination TEXT NOT NULL,
        receiver_epoch TEXT NOT NULL,
        operation_id TEXT NOT NULL,
        envelope_version TEXT NOT NULL,
        ciphertext BLOB NOT NULL,
        envelope_digest TEXT NOT NULL,
        created_at REAL NOT NULL,
        expires_at REAL NOT NULL,
        ack_until REAL NOT NULL,
        state TEXT NOT NULL CHECK(state IN ('pending','issued','acked','expired','revoked')),
        issued_at REAL,
        delivery_receipt TEXT,
        acked_at REAL,
        retention_until REAL NOT NULL,
        UNIQUE (binding_id, sender_principal, operation_id),
        FOREIGN KEY (binding_id) REFERENCES mailbox_v2_bindings(binding_id)
    )""",
    """CREATE TABLE IF NOT EXISTS mailbox_v2_tombstones (
        binding_id TEXT NOT NULL,
        mailbox_id TEXT NOT NULL,
        sender_principal TEXT NOT NULL,
        recipient_id TEXT NOT NULL,
        destination TEXT NOT NULL,
        receiver_epoch TEXT NOT NULL,
        operation_id TEXT NOT NULL,
        envelope_digest TEXT NOT NULL,
        delivery_receipt TEXT,
         expires_at REAL NOT NULL,
        ack_until REAL NOT NULL,
        PRIMARY KEY (binding_id, sender_principal, operation_id),
        FOREIGN KEY (binding_id) REFERENCES mailbox_v2_bindings(binding_id)
    )""",
    "CREATE INDEX IF NOT EXISTS mailbox_v2_items_route ON mailbox_v2_items (binding_id, state, mailbox_id)",
    """CREATE TABLE IF NOT EXISTS mailbox_v2_local_routes (
        binding_id TEXT PRIMARY KEY,
        relay_identity TEXT NOT NULL,
        sender_principal TEXT NOT NULL,
        recipient_id TEXT NOT NULL,
        destination TEXT NOT NULL,
        receiver_epoch TEXT NOT NULL,
        descriptor_digest TEXT NOT NULL,
        state TEXT NOT NULL CHECK(state IN ('active','revoked')),
        installed_at REAL NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS mailbox_v2_inbox (
        relay_identity TEXT NOT NULL,
        binding_id TEXT NOT NULL,
        mailbox_id TEXT NOT NULL,
        sender_principal TEXT NOT NULL,
        recipient_id TEXT NOT NULL,
        destination TEXT NOT NULL,
        receiver_epoch TEXT NOT NULL,
        operation_id TEXT NOT NULL,
        envelope_version TEXT NOT NULL,
        ciphertext BLOB NOT NULL,
        envelope_digest TEXT NOT NULL,
        delivery_receipt TEXT NOT NULL,
        received_at REAL NOT NULL,
        PRIMARY KEY (relay_identity, binding_id, mailbox_id)
    )""",
    """CREATE TABLE IF NOT EXISTS mailbox_v2_pending_acks (
        relay_identity TEXT NOT NULL,
        binding_id TEXT NOT NULL,
        mailbox_id TEXT NOT NULL,
        operation_id TEXT NOT NULL,
        delivery_receipt TEXT NOT NULL,
        envelope_digest TEXT NOT NULL,
        PRIMARY KEY (relay_identity, binding_id, mailbox_id)
    )""",
)


class MailboxRouteV2Relay:
    def __init__(self, journal):
        if type(journal) is not Journal:
            raise ValueError('MailboxRoute v2 relay requires a Journal')
        self.journal = journal
        with journal.transaction() as connection:
            tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if set(('mailbox_v2_bindings', 'mailbox_v2_acl', 'mailbox_v2_items',
                    'mailbox_v2_tombstones')) - tables:
                raise ValueError('MailboxRoute v2 relay must be explicitly installed')

    @classmethod
    def install(cls, journal):
        if type(journal) is not Journal:
            raise ValueError('MailboxRoute v2 relay requires a Journal')
        with journal.transaction() as connection:
            if connection.execute("SELECT 1 FROM sqlite_master WHERE name IN ('mailbox_v2_local_routes','mailbox_v2_outbox','native_receiver_role','mailbox_bindings','pull_operations')").fetchone():
                raise ValueError('Use a separate relay journal')
            if (connection.execute('PRAGMA application_id').fetchone()[0] != 0
                    or connection.execute("SELECT 1 FROM tasks LIMIT 1").fetchone()
                    or connection.execute("SELECT 1 FROM grants WHERE capability NOT IN "
                                          "('mailbox.write','mailbox.read','status.read') LIMIT 1").fetchone()):
                raise ValueError('Use a clean dedicated relay journal')
            for statement in V2_STATEMENTS[:5]:
                connection.execute(statement)
            columns = {row[1] for row in connection.execute('PRAGMA table_info(mailbox_v2_tombstones)')}
            if 'expires_at' not in columns:
                connection.execute('ALTER TABLE mailbox_v2_tombstones ADD COLUMN expires_at REAL')
                connection.execute('UPDATE mailbox_v2_tombstones SET expires_at=ack_until-? '
                                   'WHERE expires_at IS NULL', (ACK_GRACE,))
        return cls(journal)

    def create_route(self, sender_principal, recipient_principal, recipient_id,
                     destination, receiver_epoch):
        self._principal(sender_principal)
        self._principal(recipient_principal)
        if sender_principal == recipient_principal:
            raise RpcError(-32602, 'Mailbox v2 requires distinct sender and recipient principals')
        self._label(recipient_id, 'recipient ID')
        if not PROFILE.fullmatch(destination):
            raise ValueError('Invalid route destination')
        if not EPOCH.fullmatch(receiver_epoch):
            raise ValueError('Invalid route receiver epoch')
        binding_id = str(uuid4())
        descriptor = self._descriptor(binding_id, sender_principal, recipient_id,
                                      destination, receiver_epoch)
        with self.journal.transaction() as connection:
            self._pairs(connection, sender_principal, recipient_principal)
            connection.execute('''INSERT INTO mailbox_v2_bindings
                (binding_id, relay_identity, sender_principal, recipient_principal,
                 recipient_id, destination, receiver_epoch, descriptor_digest, state, created_at)
                VALUES (?,?,?,?,?,?,?,?, 'active', ?)''',
                (binding_id, self.journal.profile, sender_principal, recipient_principal,
                 recipient_id, destination, receiver_epoch, descriptor['descriptor_digest'],
                 self.journal.clock()))
            connection.executemany('''INSERT INTO mailbox_v2_acl
                (binding_id, principal, capability, state) VALUES (?,?,?, 'active')''',
                ((binding_id, sender_principal, 'mailbox.write'),
                 (binding_id, recipient_principal, 'mailbox.read'),
                 (binding_id, recipient_principal, 'mailbox.ack')))
        return descriptor

    def descriptor(self, binding_id):
        with self.journal.transaction() as connection:
            row = self._binding(connection, binding_id)
            return self._descriptor(row['binding_id'], row['sender_principal'], row['recipient_id'],
                                    row['destination'], row['receiver_epoch'])

    def revoke(self, binding_id):
        with self.journal.transaction() as connection:
            row = self._binding(connection, binding_id)
            connection.execute("UPDATE mailbox_v2_bindings SET state='revoked' WHERE binding_id=?",
                               (row['binding_id'],))
            connection.execute("UPDATE mailbox_v2_acl SET state='revoked' WHERE binding_id=?",
                               (row['binding_id'],))
            connection.execute("UPDATE mailbox_v2_items SET state='revoked' WHERE binding_id=? "
                               "AND state IN ('pending','issued','expired')", (row['binding_id'],))

    def put(self, actor, binding_id, operation_id, ciphertext, expires_at, envelope_version='v1'):
        self._principal(actor)
        self._operation(operation_id)
        data = self._ciphertext(ciphertext)
        expires_at = self._expiry(expires_at)
        if not isinstance(envelope_version, str) or not envelope_version or len(envelope_version) > 32:
            raise RpcError(-32602, 'Invalid envelope version')
        with self.journal.transaction() as connection:
            binding = self._authorized(connection, binding_id, actor, 'mailbox.write')
            now = self.journal.clock()
            digest = self._item_digest(binding, operation_id, envelope_version, expires_at, data)
            existing = connection.execute('''SELECT * FROM mailbox_v2_items
                WHERE binding_id=? AND sender_principal=? AND operation_id=?''',
                (binding['binding_id'], actor, operation_id)).fetchone()
            if existing is not None:
                return self._same_or_conflict(existing['envelope_digest'], digest, existing)
            tombstone = connection.execute('''SELECT * FROM mailbox_v2_tombstones
                WHERE binding_id=? AND sender_principal=? AND operation_id=?''',
                (binding['binding_id'], actor, operation_id)).fetchone()
            if tombstone is not None:
                return self._same_or_conflict(tombstone['envelope_digest'], digest, tombstone)
            if not now < expires_at <= now + MAX_TTL:
                raise RpcError(-32602, 'Request expiry outside the acceptance window')
            self._check_quota(connection, len(data))
            mailbox_id = str(uuid4())
            ack_until = expires_at + ACK_GRACE
            connection.execute('''INSERT INTO mailbox_v2_items
                (binding_id, mailbox_id, sender_principal, recipient_id, destination, receiver_epoch,
                 operation_id, envelope_version, ciphertext, envelope_digest, created_at, expires_at,
                 ack_until, state, retention_until)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,'pending',?)''',
                (binding['binding_id'], mailbox_id, actor, binding['recipient_id'], binding['destination'],
                 binding['receiver_epoch'], operation_id, envelope_version, data, digest, now,
                 expires_at, ack_until, ack_until))
            return self._receipt(connection.execute('SELECT * FROM mailbox_v2_items WHERE mailbox_id=?',
                                                   (mailbox_id,)).fetchone())

    def poll(self, actor, binding_id):
        self._principal(actor)
        with self.journal.transaction() as connection:
            binding = self._authorized(connection, binding_id, actor, 'mailbox.read')
            now = self.journal.clock()
            while True:
                row = connection.execute('''SELECT * FROM mailbox_v2_items
                    WHERE binding_id=? AND state IN ('pending','issued') ORDER BY rowid LIMIT 1''',
                    (binding['binding_id'],)).fetchone()
                if row is None:
                    return None
                if now >= row['expires_at']:
                    connection.execute("UPDATE mailbox_v2_items SET state='expired' WHERE mailbox_id=? AND state=?",
                                       (row['mailbox_id'], row['state']))
                    continue
                if row['state'] == 'pending':
                    connection.execute("UPDATE mailbox_v2_items SET state='issued', issued_at=?, delivery_receipt=? "
                                       "WHERE mailbox_id=? AND state='pending'",
                                       (now, 'mbx2:' + row['mailbox_id'], row['mailbox_id']))
                return self._envelope(connection.execute('SELECT * FROM mailbox_v2_items WHERE mailbox_id=?',
                                                         (row['mailbox_id'],)).fetchone())

    def ack(self, actor, binding_id, mailbox_id, operation_id, delivery_receipt, envelope_digest):
        self._principal(actor)
        self._operation(operation_id)
        with self.journal.transaction() as connection:
            binding = self._authorized(connection, binding_id, actor, 'mailbox.ack')
            row = connection.execute('''SELECT * FROM mailbox_v2_items WHERE binding_id=? AND mailbox_id=?
                AND operation_id=?''', (binding['binding_id'], mailbox_id, operation_id)).fetchone()
            if row is None:
                row = connection.execute('''SELECT * FROM mailbox_v2_tombstones
                    WHERE binding_id=? AND mailbox_id=? AND operation_id=?''',
                    (binding['binding_id'], mailbox_id, operation_id)).fetchone()
                if row is None:
                    raise RpcError(-32001, 'Mailbox item unknown on this route')
                self._check_ack_identity(row, delivery_receipt, envelope_digest)
                return {'status': 'ack_window_closed', 'mailbox_id': row['mailbox_id'],
                        'delivery_receipt': row['delivery_receipt'], 'envelope_digest': row['envelope_digest']}
            self._check_ack_identity(row, delivery_receipt, envelope_digest)
            if row['state'] == 'acked':
                return {'status': 'acked', 'mailbox_id': row['mailbox_id'],
                        'delivery_receipt': row['delivery_receipt'], 'envelope_digest': row['envelope_digest']}
            if row['delivery_receipt'] is None:
                raise RpcError(-32009, 'Item was never issued')
            if self.journal.clock() > row['ack_until']:
                return {'status': 'ack_window_closed', 'mailbox_id': row['mailbox_id'],
                        'delivery_receipt': row['delivery_receipt'], 'envelope_digest': row['envelope_digest']}
            connection.execute("UPDATE mailbox_v2_items SET state='acked', acked_at=? WHERE mailbox_id=? "
                               "AND state IN ('issued','expired')", (self.journal.clock(), row['mailbox_id']))
            return {'status': 'acked', 'mailbox_id': row['mailbox_id'],
                    'delivery_receipt': row['delivery_receipt'], 'envelope_digest': row['envelope_digest']}

    def cleanup(self, limit=100):
        if type(limit) is not int or limit < 1:
            raise ValueError('Cleanup limit must be a positive integer')
        with self.journal.transaction() as connection:
            now = self.journal.clock()
            connection.execute("UPDATE mailbox_v2_items SET state='expired' WHERE state='pending' AND expires_at <= ?",
                               (now,))
            rows = connection.execute('''SELECT rowid, * FROM mailbox_v2_items
                WHERE (state IN ('acked','expired','revoked') OR (state='issued' AND ack_until < ?))
                  AND retention_until < ? ORDER BY rowid LIMIT ?''', (now, now, limit)).fetchall()
            moved = 0
            for row in rows:
                connection.execute('''INSERT OR IGNORE INTO mailbox_v2_tombstones
                    (binding_id, mailbox_id, sender_principal, recipient_id, destination, receiver_epoch,
                     operation_id, envelope_digest, delivery_receipt, expires_at, ack_until)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?)''',
                    (row['binding_id'], row['mailbox_id'], row['sender_principal'], row['recipient_id'],
                     row['destination'], row['receiver_epoch'], row['operation_id'], row['envelope_digest'],
                     row['delivery_receipt'], row['expires_at'], row['ack_until']))
                moved += connection.execute("DELETE FROM mailbox_v2_items WHERE rowid=? AND state IN "
                                           "('acked','expired','revoked','issued') AND retention_until < ?",
                                           (row['rowid'], now)).rowcount
            return moved

    def _pairs(self, connection, sender, recipient):
        if sender == recipient:
            raise RpcError(-32050, 'Distinct mailbox pairings required')
        for principal, role in ((sender, 'mailbox.write'), (recipient, 'mailbox.read')):
            if not principal.startswith('pair:') or not connection.execute('''
                SELECT 1 FROM pairings p JOIN grants g ON g.sender='pair:' || p.pairing_id
                WHERE p.pairing_id=? AND p.state='paired' AND p.capabilities=?
                  AND g.destination=? AND g.capability=?''',
                (principal[5:], canonical_json([role, 'status.read']), self.journal.profile, role)).fetchone():
                raise RpcError(-32050, 'Active dedicated mailbox pairing required')

    def _authorized(self, connection, binding_id, actor, capability):
        row = self._binding(connection, binding_id)
        self._pairs(connection, row['sender_principal'], row['recipient_principal'])
        expected = row['sender_principal' if capability == 'mailbox.write' else 'recipient_principal']
        if actor != expected or connection.execute('''SELECT 1 FROM mailbox_v2_acl WHERE binding_id=? AND principal=?
            AND capability=? AND state='active' ''', (binding_id, actor, capability)).fetchone() is None:
            raise RpcError(-32050, 'Mailbox capability denied')
        return row

    @staticmethod
    def _binding(connection, binding_id):
        if not isinstance(binding_id, str):
            raise RpcError(-32602, 'Invalid binding ID')
        try:
            if str(UUID(binding_id)) != binding_id:
                raise ValueError
        except ValueError:
            raise RpcError(-32602, 'Invalid binding ID') from None
        row = connection.execute('SELECT * FROM mailbox_v2_bindings WHERE binding_id=?', (binding_id,)).fetchone()
        if row is None or row['state'] != 'active':
            raise RpcError(-32050, 'Mailbox route is revoked or unknown')
        return row

    @staticmethod
    def _same_or_conflict(existing_digest, digest, row):
        if existing_digest != digest:
            raise RpcError(-32009, 'Operation ID already has a different payload')
        return {'mailbox_id': row['mailbox_id'], 'state': row['state'] if 'state' in row.keys() else 'tombstoned',
                'envelope_digest': row['envelope_digest'], 'delivery_receipt': row['delivery_receipt'],
                'expires_at': row['expires_at'], 'binding_id': row['binding_id']}

    def _descriptor(self, binding_id, sender_principal, recipient_id, destination, receiver_epoch):
        body = {'schema': 'mycelium.mailbox.route.v2', 'binding_id': binding_id,
                'relay_identity': self.journal.profile, 'sender_principal': sender_principal,
                'recipient_id': recipient_id, 'destination': destination, 'receiver_epoch': receiver_epoch}
        body['descriptor_digest'] = 'sha256:' + hashlib.sha256(canonical_json(body).encode('ascii')).hexdigest()
        return body

    def _item_digest(self, binding, operation_id, envelope_version, expires_at, ciphertext):
        body = canonical_json([binding['descriptor_digest'], operation_id, envelope_version, expires_at])
        return 'sha256:' + hashlib.sha256(body.encode('ascii') + b'\x00' + ciphertext).hexdigest()

    @staticmethod
    def _check_ack_identity(row, delivery_receipt, envelope_digest):
        if row['delivery_receipt'] is None or row['delivery_receipt'] != delivery_receipt:
            raise RpcError(-32009, 'Delivery receipt does not match')
        if row['envelope_digest'] != envelope_digest:
            raise RpcError(-32009, 'Envelope digest does not match')

    def _check_quota(self, connection, size):
        rows, total = connection.execute('SELECT count(*), COALESCE(sum(LENGTH(ciphertext)),0) FROM mailbox_v2_items').fetchone()
        if rows + 1 > MAX_LIVE_ITEMS or total + size > MAX_LIVE_CIPHERTEXT:
            raise RpcError(-32010, 'Mailbox v2 relay is full')
        tombstones, metadata = connection.execute(
            'SELECT count(*), COALESCE(sum(LENGTH(envelope_digest) + COALESCE(LENGTH(delivery_receipt),0)),0) '
            'FROM mailbox_v2_tombstones').fetchone()
        if (tombstones + rows >= MAX_TOMBSTONES
                or metadata + 256 * (rows + 1) > MAX_TOMBSTONE_METADATA):
            raise RpcError(-32010, 'Mailbox v2 tombstone limit reached')

    @staticmethod
    def _envelope(row):
        return {'mailbox_id': row['mailbox_id'], 'binding_id': row['binding_id'],
                'sender_principal': row['sender_principal'], 'recipient_id': row['recipient_id'],
                'destination': row['destination'], 'receiver_epoch': row['receiver_epoch'],
                'operation_id': row['operation_id'], 'envelope_version': row['envelope_version'],
                'ciphertext': bytes(row['ciphertext']), 'envelope_digest': row['envelope_digest'],
                'delivery_receipt': row['delivery_receipt'], 'expires_at': row['expires_at'],
                'ack_until': row['ack_until']}

    @staticmethod
    def _receipt(row):
        return {'mailbox_id': row['mailbox_id'], 'binding_id': row['binding_id'],
                'state': row['state'], 'envelope_digest': row['envelope_digest'],
                'delivery_receipt': row['delivery_receipt'], 'expires_at': row['expires_at']}

    @staticmethod
    def _principal(value):
        if not isinstance(value, str) or not value or len(value) > 256:
            raise RpcError(-32602, 'Invalid mailbox principal')

    @staticmethod
    def _label(value, name):
        if not isinstance(value, str) or not value or len(value) > 256:
            raise ValueError(f'Invalid {name}')

    @staticmethod
    def _operation(value):
        if not valid_id(value):
            raise RpcError(-32602, 'Invalid operation ID')

    @staticmethod
    def _ciphertext(value):
        if type(value) not in (bytes, bytearray) or not value or len(value) > MAX_ITEM_CIPHERTEXT:
            raise RpcError(-32602, 'Invalid mailbox ciphertext')
        return bytes(value)

    def _expiry(self, value):
        if type(value) not in (int, float) or not math.isfinite(value) or value <= 0:
            raise RpcError(-32602, 'Invalid expiry')
        return float(value)


class MailboxRouteV2Inbox:
    def __init__(self, journal, relay_identity):
        if type(journal) is not Journal or not isinstance(relay_identity, str) or not relay_identity:
            raise ValueError('MailboxRoute v2 inbox requires a Journal and relay identity')
        self.journal = journal
        self.relay_identity = relay_identity
        with journal.transaction() as connection:
            if connection.execute("SELECT 1 FROM sqlite_master WHERE name IN ('mailbox_v2_bindings','mailbox_v2_outbox')").fetchone():
                raise ValueError('Use a separate recipient journal')
            for statement in V2_STATEMENTS[5:]:
                connection.execute(statement)

    def install_descriptor(self, descriptor):
        self._validate_descriptor(descriptor)
        if descriptor['destination'] != self.journal.profile or descriptor['receiver_epoch'] != self.journal.epoch:
            raise RpcError(-32009, 'Route descriptor targets a different recipient generation')
        if descriptor['relay_identity'] != self.relay_identity:
            raise RpcError(-32009, 'Route descriptor targets a different relay')
        with self.journal.transaction() as connection:
            existing = connection.execute('''SELECT * FROM mailbox_v2_local_routes
                WHERE binding_id=?''', (descriptor['binding_id'],)).fetchone()
            if existing is not None:
                immutable = ('relay_identity', 'sender_principal', 'recipient_id', 'destination',
                             'receiver_epoch', 'descriptor_digest')
                if any(existing[field] != descriptor[field] for field in immutable):
                    raise RpcError(-32009, 'Mailbox v2 route descriptor is immutable')
                # Re-installing the same descriptor after revoke is deliberately a
                # no-op. A restart must never turn a revoked local route active.
                return
            connection.execute('''INSERT INTO mailbox_v2_local_routes
                (binding_id, relay_identity, sender_principal, recipient_id, destination, receiver_epoch,
                 descriptor_digest, state, installed_at) VALUES (?,?,?,?,?,?,?,'active',?)
                ''',
                (descriptor['binding_id'], descriptor['relay_identity'], descriptor['sender_principal'],
                 descriptor['recipient_id'], descriptor['destination'], descriptor['receiver_epoch'],
                 descriptor['descriptor_digest'], self.journal.clock()))

    def revoke(self, binding_id):
        with self.journal.transaction() as connection:
            changed = connection.execute("UPDATE mailbox_v2_local_routes SET state='revoked' WHERE binding_id=?",
                                        (binding_id,)).rowcount
            if not changed:
                raise RpcError(-32001, 'Unknown local mailbox route')

            connection.execute('DELETE FROM mailbox_v2_pending_acks WHERE binding_id=?', (binding_id,))

    def accept(self, envelope):
        if not isinstance(envelope, dict):
            raise RpcError(-32602, 'Malformed mailbox v2 envelope')
        required = {'mailbox_id','binding_id','sender_principal','recipient_id','destination','receiver_epoch',
                    'operation_id','envelope_version','ciphertext','envelope_digest','delivery_receipt'}
        allowed = required | {'expires_at', 'ack_until'}
        if not allowed == set(envelope):
            raise RpcError(-32602, 'Incomplete mailbox envelope')
        expires_at = envelope['expires_at']
        if type(expires_at) not in (int, float) or not math.isfinite(expires_at) or expires_at <= 0:
            raise RpcError(-32602, 'Malformed mailbox v2 expiry')
        mid = envelope['mailbox_id']
        try:
            if not isinstance(mid, str) or str(UUID(mid)) != mid or envelope['delivery_receipt'] != 'mbx2:' + mid:
                raise ValueError
        except ValueError:
            raise RpcError(-32602, 'Invalid mailbox delivery identity') from None
        MailboxRouteV2Relay._operation(envelope['operation_id'])
        if not isinstance(envelope['binding_id'], str) or not isinstance(envelope['envelope_version'], str):
            raise RpcError(-32602, 'Malformed mailbox v2 envelope')
        data = MailboxRouteV2Relay._ciphertext(envelope['ciphertext'])
        with self.journal.transaction() as connection:
            route = connection.execute('''SELECT * FROM mailbox_v2_local_routes
                WHERE binding_id=? AND relay_identity=? AND state='active' ''',
                (envelope['binding_id'], self.relay_identity)).fetchone()
            if route is None:
                raise RpcError(-32050, 'Mailbox v2 route is not locally allowed')
            for field in ('sender_principal','recipient_id','destination','receiver_epoch'):
                if route[field] != envelope[field]:
                    raise RpcError(-32009, 'Mailbox v2 route descriptor mismatch')
            digest = self._digest(route['descriptor_digest'], envelope['operation_id'],
                                  envelope['envelope_version'], envelope.get('expires_at'), data)
            if digest != envelope['envelope_digest']:
                raise RpcError(-32009, 'Mailbox v2 envelope digest mismatch')
            existing = connection.execute('''SELECT * FROM mailbox_v2_inbox WHERE relay_identity=?
                AND binding_id=? AND mailbox_id=?''',
                (self.relay_identity, envelope['binding_id'], envelope['mailbox_id'])).fetchone()
            if existing is not None:
                if any(existing[field] != (data if field == 'ciphertext' else envelope[field])
                       for field in required):
                    raise RpcError(-32009, 'Mailbox v2 envelope identity conflict')
                return dict(existing)
            if self.journal.clock() >= expires_at:
                raise RpcError(-32009, 'New delivery expired')
            if connection.execute('''SELECT 1 FROM mailbox_v2_inbox WHERE relay_identity=?
                    AND binding_id=? AND operation_id=?''',
                    (self.relay_identity, envelope['binding_id'], envelope['operation_id'])).fetchone():
                raise RpcError(-32009, 'Mailbox operation already accepted under another ID')
            connection.execute('''INSERT INTO mailbox_v2_inbox
                (relay_identity,binding_id,mailbox_id,sender_principal,recipient_id,destination,receiver_epoch,
                 operation_id,envelope_version,ciphertext,envelope_digest,delivery_receipt,received_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)''',
                (self.relay_identity, envelope['binding_id'], envelope['mailbox_id'], envelope['sender_principal'],
                 envelope['recipient_id'], envelope['destination'], envelope['receiver_epoch'],
                 envelope['operation_id'], envelope['envelope_version'], data, envelope['envelope_digest'],
                 envelope['delivery_receipt'], self.journal.clock()))
            connection.execute('''INSERT INTO mailbox_v2_pending_acks
                (relay_identity,binding_id,mailbox_id,operation_id,delivery_receipt,envelope_digest)
                VALUES (?,?,?,?,?,?)''',
                (self.relay_identity, envelope['binding_id'], envelope['mailbox_id'],
                 envelope['operation_id'], envelope['delivery_receipt'], envelope['envelope_digest']))

            return dict(connection.execute('''SELECT * FROM mailbox_v2_inbox WHERE relay_identity=?
                AND binding_id=? AND mailbox_id=?''',
                (self.relay_identity, envelope['binding_id'], envelope['mailbox_id'])).fetchone())

    def pending(self, binding_id):
        with self.journal.transaction() as connection:
            if not connection.execute('''SELECT 1 FROM mailbox_v2_local_routes WHERE relay_identity=?
                    AND binding_id=? AND state='active' ''', (self.relay_identity, binding_id)).fetchone():
                raise RpcError(-32050, 'Mailbox route revoked locally')
            row = connection.execute('''SELECT i.* FROM mailbox_v2_pending_acks p JOIN mailbox_v2_inbox i
                USING (relay_identity,binding_id,mailbox_id)
                WHERE p.relay_identity=? AND p.binding_id=? ORDER BY p.rowid LIMIT 1''',
                (self.relay_identity, binding_id)).fetchone()
            return dict(row) if row else None

    def forget_ack(self, binding_id, mailbox_id):
        with self.journal.transaction() as connection:
            connection.execute('''DELETE FROM mailbox_v2_pending_acks WHERE relay_identity=?
                AND binding_id=? AND mailbox_id=?''', (self.relay_identity, binding_id, mailbox_id))

    @staticmethod
    def _validate_descriptor(descriptor):
        required = {'schema','binding_id','relay_identity','sender_principal','recipient_id','destination',
                    'receiver_epoch','descriptor_digest'}
        if not isinstance(descriptor, dict) or set(descriptor) != required:
            raise RpcError(-32602, 'Malformed mailbox v2 route descriptor')
        if descriptor['schema'] != 'mycelium.mailbox.route.v2':
            raise RpcError(-32602, 'Unsupported mailbox v2 route descriptor')
        try:
            if str(UUID(descriptor['binding_id'])) != descriptor['binding_id']:
                raise ValueError
        except (ValueError, AttributeError):
            raise RpcError(-32602, 'Invalid mailbox v2 binding ID') from None
        if (not isinstance(descriptor['relay_identity'], str) or not descriptor['relay_identity']
                or not isinstance(descriptor['sender_principal'], str) or not descriptor['sender_principal']
                or not isinstance(descriptor['recipient_id'], str) or not descriptor['recipient_id']
                or not PROFILE.fullmatch(descriptor['destination'])
                or not EPOCH.fullmatch(descriptor['receiver_epoch'])):
            raise RpcError(-32602, 'Malformed mailbox v2 route descriptor')
        body = dict(descriptor)
        digest = body.pop('descriptor_digest')
        expected = 'sha256:' + hashlib.sha256(canonical_json(body).encode('ascii')).hexdigest()
        if digest != expected:
            raise RpcError(-32009, 'Mailbox v2 route descriptor digest mismatch')

    @staticmethod
    def _digest(descriptor_digest, operation_id, envelope_version, expires_at, ciphertext):
        body = canonical_json([descriptor_digest, operation_id, envelope_version, expires_at])
        return 'sha256:' + hashlib.sha256(body.encode('ascii') + b'\x00' + ciphertext).hexdigest()


__all__ = ['MailboxRouteV2Relay', 'MailboxRouteV2Inbox']
