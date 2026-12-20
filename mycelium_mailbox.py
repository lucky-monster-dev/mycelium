"""Loopback mailbox storage on the authoritative receiver Journal.

Opt-in, storage-only stage: binds paired routes, stores opaque ciphertext
items, and moves them pending -> issued -> acked / expired / revoked.
Nothing here creates tasks or dispatches models, and receipts never reveal
plaintext. Every route operation runs BEGIN IMMEDIATE on the Journal so
authorization, lookup, state transition, and cleanup linearize by commit
order.
"""

import hashlib
import math
from uuid import UUID, uuid4

from mycelium_protocol import RpcError, canonical_json, valid_id
from mycelium_store import Journal

MAX_TTL = 300
ACK_GRACE = 60
MAX_ITEM_CIPHERTEXT = 256 * 1024
MAX_LIVE_ITEMS = 2000
MAX_LIVE_CIPHERTEXT = 16 * 1024 * 1024
MAX_SENDER_CIPHERTEXT = 4 * 1024 * 1024
MAX_TOMBSTONES = 10000
MAX_TOMBSTONE_METADATA = 8 * 1024 * 1024
TOMBSTONE_RESERVATION = 256
DEFAULT_CLEANUP_LIMIT = 100
MAX_CLEANUP_LIMIT = 1000

MAILBOX_STATEMENTS = (
    """CREATE TABLE IF NOT EXISTS mailbox_bindings (
        binding_id TEXT PRIMARY KEY,
        pairing_sender TEXT NOT NULL,
        pairing_recipient TEXT NOT NULL,
        principal_sender TEXT NOT NULL,
        principal_recipient TEXT NOT NULL,
        destination TEXT NOT NULL,
        receiver_epoch TEXT NOT NULL,
        state TEXT NOT NULL CHECK(state IN ('active', 'revoked')),
        created_at REAL NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS mailbox_routes (
        binding_id TEXT NOT NULL,
        principal TEXT NOT NULL,
        peer_principal TEXT NOT NULL,
        capability TEXT NOT NULL CHECK(capability IN ('mailbox.write','mailbox.read','mailbox.ack')),
        state TEXT NOT NULL CHECK(state IN ('active', 'revoked')),
        PRIMARY KEY (binding_id, principal, peer_principal, capability),
        FOREIGN KEY (binding_id) REFERENCES mailbox_bindings(binding_id)
    )""",
    """CREATE TABLE IF NOT EXISTS mailbox_items (
        binding_id TEXT NOT NULL,
        mailbox_id TEXT PRIMARY KEY,
        sender TEXT NOT NULL,
        recipient TEXT NOT NULL,
        destination TEXT NOT NULL,
        receiver_epoch TEXT NOT NULL,
        operation_id TEXT NOT NULL,
        envelope_version TEXT NOT NULL,
        ciphertext BLOB NOT NULL,
        envelope_digest TEXT NOT NULL,
        created_at REAL NOT NULL,
        expires_at REAL NOT NULL,
        ack_until REAL NOT NULL,
        state TEXT NOT NULL CHECK(state IN ('pending', 'issued', 'acked', 'expired', 'revoked')),
        issued_at REAL,
        delivery_receipt TEXT,
        acked_at REAL,
        ack_principal TEXT,
        retention_until REAL,
        UNIQUE(sender, destination, operation_id)
    )""",
    "CREATE INDEX IF NOT EXISTS mailbox_items_route ON mailbox_items (binding_id, state, mailbox_id)",
    """CREATE TABLE IF NOT EXISTS mailbox_tombstones (
        binding_id TEXT NOT NULL,
        mailbox_id TEXT NOT NULL,
        sender TEXT NOT NULL,
        recipient TEXT NOT NULL,
        destination TEXT NOT NULL,
        receiver_epoch TEXT NOT NULL,
        operation_id TEXT NOT NULL,
        envelope_digest TEXT NOT NULL,
        delivery_receipt TEXT,
        ack_until REAL NOT NULL,
        PRIMARY KEY (sender, destination, operation_id)
    )""",
)


class MailboxStore:
    def __init__(self, journal):
        if not isinstance(journal, Journal):
            raise ValueError('Mailbox storage requires the receiver Journal')
        self.journal = journal
        with journal.transaction() as connection:
            tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if {'mailbox_bindings', 'mailbox_routes', 'mailbox_items', 'mailbox_tombstones'} - tables:
                raise ValueError('Mailbox storage must be explicitly installed on this journal')
            if 'pairings' not in tables:
                raise ValueError('Pairing must be explicitly installed on this journal')

    @classmethod
    def install(cls, journal):
        if not isinstance(journal, Journal):
            raise ValueError('Mailbox storage requires the receiver Journal')
        with journal.transaction() as connection:
            for statement in MAILBOX_STATEMENTS:
                connection.execute(statement)
            if connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='pairings'").fetchone() is None:
                raise ValueError('Pairing must be explicitly installed on this journal')
        return cls(journal)

    def bind_route(self, pairing_sender, principal_sender, pairing_recipient, principal_recipient,
                   *, destination=None, receiver_epoch=None):
        sender_id = self._pairing_id(pairing_sender)
        recipient_id = self._pairing_id(pairing_recipient)
        if sender_id == recipient_id:
            raise ValueError('A route needs two distinct pairings')
        if not isinstance(principal_sender, str) or principal_sender != 'pair:' + sender_id:
            raise ValueError('Sender principal does not match the pairing')
        if not isinstance(principal_recipient, str) or principal_recipient != 'pair:' + recipient_id:
            raise ValueError('Recipient principal does not match the pairing')
        with self.journal.transaction() as connection:
            sender_state = connection.execute('SELECT state FROM pairings WHERE pairing_id=?', (sender_id,)).fetchone()
            recipient_state = connection.execute('SELECT state FROM pairings WHERE pairing_id=?', (recipient_id,)).fetchone()
            if sender_state is None or recipient_state is None:
                raise ValueError('Unknown pairing')
            if sender_state['state'] != 'paired' or recipient_state['state'] != 'paired':
                raise ValueError('Route requires paired pairings')
            if destination is not None and destination != self.journal.profile:
                raise ValueError('Route destination must match this receiver journal')
            if receiver_epoch is not None and receiver_epoch != self.journal.epoch:
                raise ValueError('Route receiver epoch must match this receiver journal')
            destination = self.journal.profile
            receiver_epoch = self.journal.epoch
            existing = connection.execute('''SELECT binding_id FROM mailbox_bindings
                WHERE pairing_sender=? AND pairing_recipient=? AND principal_sender=?
                  AND principal_recipient=? AND destination=? AND receiver_epoch=? AND state='active' ''',
                (sender_id, recipient_id, principal_sender, principal_recipient,
                 destination, receiver_epoch)).fetchone()
            if existing is not None:
                return existing['binding_id']
            binding_id = str(uuid4())
            connection.execute('''INSERT INTO mailbox_bindings
                (binding_id, pairing_sender, pairing_recipient, principal_sender, principal_recipient,
                 destination, receiver_epoch, state, created_at)
                VALUES (?,?,?,?,?,?,?, 'active', ?)''',
                (binding_id, sender_id, recipient_id, principal_sender, principal_recipient,
                 destination, receiver_epoch, self.journal.clock()))
            connection.executemany('''INSERT INTO mailbox_routes
                (binding_id, principal, peer_principal, capability, state) VALUES (?,?,?,?, 'active')''',
                ((binding_id, principal_sender, principal_recipient, 'mailbox.write'),
                 (binding_id, principal_recipient, principal_sender, 'mailbox.read'),
                 (binding_id, principal_recipient, principal_sender, 'mailbox.ack')))
            return binding_id

    def revoke_binding(self, binding_id):
        if not isinstance(binding_id, str) or not binding_id:
            raise ValueError('Invalid binding ID')
        with self.journal.transaction() as connection:
            row = connection.execute('SELECT * FROM mailbox_bindings WHERE binding_id=?', (binding_id,)).fetchone()
            if row is None:
                raise ValueError('Unknown binding')
            connection.execute("UPDATE mailbox_bindings SET state='revoked' WHERE binding_id=?", (binding_id,))
            connection.execute("UPDATE mailbox_routes SET state='revoked' WHERE binding_id=?", (binding_id,))
            connection.execute("UPDATE mailbox_items SET state='revoked' "
                               "WHERE binding_id=? AND state IN ('pending', 'issued', 'expired')", (binding_id,))
            return 'revoked'

    def put(self, sender, recipient, operation_id, ciphertext, expires_at, envelope_version='v1'):
        self._principals(sender, recipient)
        self._operation_id(operation_id)
        data = self._ciphertext(ciphertext)
        self._expires_at(expires_at)
        expires_at = float(expires_at)
        if not isinstance(envelope_version, str) or not envelope_version or len(envelope_version) > 32:
            raise RpcError(-32602, 'Invalid envelope version')
        with self.journal.transaction() as connection:
            binding = self._active_binding(connection, sender, recipient, 'mailbox.write')
            destination, receiver_epoch = self.journal.profile, self.journal.epoch
            now = self.journal.clock()
            digest = self._digest(binding['binding_id'], sender, recipient, destination, receiver_epoch,
                                  operation_id, envelope_version, expires_at, data)
            existing = connection.execute('SELECT * FROM mailbox_items WHERE sender=? AND destination=? AND operation_id=?',
                                         (sender, destination, operation_id)).fetchone()
            if existing is not None:
                if existing['envelope_digest'] != digest:
                    raise RpcError(-32009, 'Operation ID already has a different payload')
                return self._item_receipt(existing)
            tombstone = connection.execute('SELECT * FROM mailbox_tombstones WHERE sender=? AND destination=? AND operation_id=?',
                                          (sender, destination, operation_id)).fetchone()
            if tombstone is not None:
                if tombstone['envelope_digest'] != digest:
                    raise RpcError(-32009, 'Operation ID already has a different payload')
                return self._tombstone_receipt(tombstone)
            if not now < expires_at <= now + MAX_TTL:
                raise RpcError(-32602, 'Request expiry outside the acceptance window')
            self._check_quota(connection, sender, len(data))
            mailbox_id = str(uuid4())
            ack_until = expires_at + ACK_GRACE
            connection.execute('''INSERT INTO mailbox_items
                (binding_id, mailbox_id, sender, recipient, destination, receiver_epoch, operation_id,
                 envelope_version, ciphertext, envelope_digest, created_at, expires_at, ack_until,
                 state, retention_until)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)''',
                (binding['binding_id'], mailbox_id, sender, recipient, destination, receiver_epoch, operation_id,
                 envelope_version, data, digest, now, expires_at, ack_until, 'pending', ack_until))
            return self._item_receipt(connection.execute('SELECT * FROM mailbox_items WHERE mailbox_id=?',
                                                         (mailbox_id,)).fetchone())

    def poll(self, sender, recipient):
        self._principals(sender, recipient)
        with self.journal.transaction() as connection:
            binding = self._active_binding(connection, sender, recipient, 'mailbox.read')
            now = self.journal.clock()
            while True:
                head = connection.execute('''SELECT * FROM mailbox_items
                    WHERE binding_id=? AND state IN ('pending', 'issued') ORDER BY rowid LIMIT 1''',
                                          (binding['binding_id'],)).fetchone()
                if head is None:
                    return None
                if now >= head['expires_at']:
                    connection.execute("UPDATE mailbox_items SET state='expired' "
                                       "WHERE mailbox_id=? AND state=?",
                                       (head['mailbox_id'], head['state']))
                    continue
                if head['state'] == 'pending':
                    connection.execute("UPDATE mailbox_items SET state='issued', issued_at=?, delivery_receipt=? "
                                       "WHERE mailbox_id=? AND state='pending'",
                                       (now, 'mbx:' + head['mailbox_id'], head['mailbox_id']))
                return self._item_receipt(connection.execute('SELECT * FROM mailbox_items WHERE mailbox_id=?',
                                                             (head['mailbox_id'],)).fetchone(), include_ciphertext=True)

    def ack(self, sender, recipient, operation_id, delivery_receipt, *, mailbox_id=None,
            envelope_digest=None):
        self._principals(sender, recipient)
        self._operation_id(operation_id)
        if not isinstance(delivery_receipt, str) or not delivery_receipt:
            raise RpcError(-32602, 'Ack requires the issued delivery receipt')
        with self.journal.transaction() as connection:
            binding = self._active_binding(connection, sender, recipient, 'mailbox.ack')
            destination = self.journal.profile
            now = self.journal.clock()
            row = connection.execute('''SELECT * FROM mailbox_items
                WHERE binding_id=? AND sender=? AND destination=? AND operation_id=?''',
                                     (binding['binding_id'], sender, destination, operation_id)).fetchone()
            if row is None:
                tombstone = connection.execute('''SELECT * FROM mailbox_tombstones
                    WHERE binding_id=? AND sender=? AND destination=? AND operation_id=?''',
                                               (binding['binding_id'], sender, destination, operation_id)).fetchone()
                if tombstone is None:
                    raise RpcError(-32001, 'Item unknown on this route')
                if tombstone['mailbox_id'] != mailbox_id and mailbox_id is not None:
                    raise RpcError(-32009, 'Mailbox identity does not match')
                if (envelope_digest is not None
                        and tombstone['envelope_digest'] != envelope_digest):
                    raise RpcError(-32009, 'Mailbox digest does not match')
                if tombstone['delivery_receipt'] is None:
                    raise RpcError(-32009, 'Item was never issued')
                if tombstone['delivery_receipt'] != delivery_receipt:
                    raise RpcError(-32009, 'Delivery receipt does not match')
                return {'status': 'ack_window_closed', 'mailbox_id': tombstone['mailbox_id'],
                        'envelope_digest': tombstone['envelope_digest'],
                        'delivery_receipt': tombstone['delivery_receipt']}
            if row['state'] == 'revoked':
                raise RpcError(-32009, 'Route binding was revoked')
            if mailbox_id is not None and row['mailbox_id'] != mailbox_id:
                raise RpcError(-32009, 'Mailbox identity does not match')
            if envelope_digest is not None and row['envelope_digest'] != envelope_digest:
                raise RpcError(-32009, 'Mailbox digest does not match')
            if row['delivery_receipt'] is None:
                raise RpcError(-32009, 'Item was never issued')
            if row['delivery_receipt'] != delivery_receipt:
                raise RpcError(-32009, 'Delivery receipt does not match')
            if row['state'] == 'acked':
                return self._ack_receipt(row, 'acked')
            if not self._ack_window_open(now, row['ack_until']):
                return {'status': 'ack_window_closed', 'mailbox_id': row['mailbox_id'],
                        'envelope_digest': row['envelope_digest'], 'delivery_receipt': row['delivery_receipt']}
            connection.execute("UPDATE mailbox_items SET state='acked', acked_at=?, ack_principal=? "
                               "WHERE mailbox_id=? AND state IN ('issued', 'expired')",
                               (now, recipient, row['mailbox_id']))
            return {'status': 'acked', 'mailbox_id': row['mailbox_id'], 'envelope_digest': row['envelope_digest'],
                    'delivery_receipt': row['delivery_receipt'], 'acked_at': now, 'ack_principal': recipient}

    def cleanup(self, limit=DEFAULT_CLEANUP_LIMIT):
        if type(limit) is not int or limit < 1:
            raise ValueError('Cleanup limit must be a positive integer')
        limit = min(limit, MAX_CLEANUP_LIMIT)
        with self.journal.transaction() as connection:
            now = self.journal.clock()
            connection.execute("""UPDATE mailbox_items SET state='expired'
                WHERE state='pending' AND expires_at <= ?""", (now,))
            due = connection.execute('''SELECT rowid, binding_id, mailbox_id, sender, recipient, destination,
                receiver_epoch, operation_id, envelope_digest, delivery_receipt, ack_until
                FROM mailbox_items WHERE (state IN ('acked', 'expired', 'revoked')
                    OR (state='issued' AND ack_until < ?)) AND retention_until < ?
                ORDER BY rowid LIMIT ?''', (now, now, limit)).fetchall()
            moved = 0
            tombstone_rows, tombstone_bytes = connection.execute(
                'SELECT count(*), COALESCE(sum(LENGTH(envelope_digest) + COALESCE(LENGTH(delivery_receipt), 0)), 0) '
                'FROM mailbox_tombstones').fetchone()
            for row in due:
                existing = connection.execute('''SELECT 1 FROM mailbox_tombstones
                    WHERE sender=? AND destination=? AND operation_id=?''',
                    (row['sender'], row['destination'], row['operation_id'])).fetchone()
                metadata_size = len(row['envelope_digest']) + len(row['delivery_receipt'] or '')
                if existing is None and (tombstone_rows + 1 > MAX_TOMBSTONES
                                         or tombstone_bytes + metadata_size > MAX_TOMBSTONE_METADATA):
                    break
                connection.execute('''INSERT OR IGNORE INTO mailbox_tombstones
                    (binding_id, mailbox_id, sender, recipient, destination, receiver_epoch, operation_id,
                     envelope_digest, delivery_receipt, ack_until)
                    VALUES (?,?,?,?,?,?,?,?,?,?)''',
                    (row['binding_id'], row['mailbox_id'], row['sender'], row['recipient'], row['destination'],
                     row['receiver_epoch'], row['operation_id'], row['envelope_digest'],
                     row['delivery_receipt'], row['ack_until']))
                deleted = connection.execute(
                    '''DELETE FROM mailbox_items WHERE rowid=? AND state IN ('acked', 'expired', 'revoked', 'issued')
                        AND retention_until < ? AND (state != 'issued' OR ack_until < ?)''',
                    (row['rowid'], now, now)).rowcount
                if deleted:
                    moved += deleted
                    if existing is None:
                        tombstone_rows += 1
                        tombstone_bytes += metadata_size
            return moved

    def _active_binding(self, connection, sender, recipient, capability):
        rows = connection.execute('''SELECT b.*, ps.state AS pairing_sender_state, pr.state AS pairing_recipient_state
            FROM mailbox_bindings b
            JOIN pairings ps ON ps.pairing_id = b.pairing_sender
            JOIN pairings pr ON pr.pairing_id = b.pairing_recipient
            JOIN mailbox_routes mr ON mr.binding_id=b.binding_id
            WHERE b.principal_sender=? AND b.principal_recipient=?
              AND b.destination=? AND b.receiver_epoch=? AND b.state='active'
              AND mr.principal=? AND mr.peer_principal=? AND mr.capability=? AND mr.state='active' ''',
            (sender, recipient, self.journal.profile, self.journal.epoch,
             sender if capability == 'mailbox.write' else recipient,
             recipient if capability == 'mailbox.write' else sender, capability)).fetchall()
        if len(rows) != 1:
            raise RpcError(-32050, 'Route requires exactly one active binding')
        binding = rows[0]
        if binding['pairing_sender_state'] != 'paired' or binding['pairing_recipient_state'] != 'paired':
            raise RpcError(-32050, 'Route pairing is not active')
        return binding

    def _check_quota(self, connection, sender, size):
        live_rows, live_bytes = connection.execute(
            'SELECT count(*), COALESCE(sum(LENGTH(ciphertext)), 0) FROM mailbox_items').fetchone()
        prospective = live_rows + 1
        if prospective > MAX_LIVE_ITEMS or live_bytes + size > MAX_LIVE_CIPHERTEXT:
            raise RpcError(-32010, 'Mailbox is full')
        sender_bytes = connection.execute(
            'SELECT COALESCE(sum(LENGTH(ciphertext)), 0) FROM mailbox_items WHERE sender=?',
            (sender,)).fetchone()[0]
        if sender_bytes + size > MAX_SENDER_CIPHERTEXT:
            raise RpcError(-32010, 'Sender mailbox is full')
        tombstone_rows, tombstone_bytes = connection.execute(
            'SELECT count(*), COALESCE(sum(LENGTH(envelope_digest) + COALESCE(LENGTH(delivery_receipt), 0)), 0) '
            'FROM mailbox_tombstones').fetchone()
        if (tombstone_rows + prospective > MAX_TOMBSTONES
                or tombstone_bytes + prospective * TOMBSTONE_RESERVATION > MAX_TOMBSTONE_METADATA):
            raise RpcError(-32010, 'Mailbox tombstone limit reached')

    @staticmethod
    def _digest(binding_id, sender, recipient, destination, receiver_epoch, operation_id, envelope_version,
                expires_at, ciphertext):
        payload = canonical_json([sender, recipient, destination, receiver_epoch, binding_id,
                                  operation_id, envelope_version, expires_at])
        return hashlib.sha256(payload.encode('ascii') + b'\x00' + ciphertext).hexdigest()

    @staticmethod
    def _item_receipt(row, *, include_ciphertext=False):
        return {'mailbox_id': row['mailbox_id'], 'state': row['state'], 'binding_id': row['binding_id'],
                'sender': row['sender'], 'recipient': row['recipient'], 'destination': row['destination'],
                'receiver_epoch': row['receiver_epoch'], 'operation_id': row['operation_id'],
                'envelope_version': row['envelope_version'],
                'envelope_digest': row['envelope_digest'], 'delivery_receipt': row['delivery_receipt'],
                'expires_at': row['expires_at'], 'ack_until': row['ack_until']} | (
                    {'ciphertext': bytes(row['ciphertext'])} if include_ciphertext else {})

    @staticmethod
    def _tombstone_receipt(row):
        return {'mailbox_id': row['mailbox_id'], 'state': 'tombstoned', 'envelope_digest': row['envelope_digest'],
                'delivery_receipt': row['delivery_receipt'], 'expires_at': None, 'ack_until': row['ack_until']}

    @staticmethod
    def _ack_receipt(row, status):
        return {'status': status, 'mailbox_id': row['mailbox_id'], 'envelope_digest': row['envelope_digest'],
                'delivery_receipt': row['delivery_receipt'], 'acked_at': row['acked_at'],
                'ack_principal': row['ack_principal']}

    @staticmethod
    def _ack_window_open(now, ack_until):
        return now <= ack_until

    @staticmethod
    def _principals(sender, recipient):
        if not isinstance(sender, str) or not sender or not isinstance(recipient, str) or not recipient:
            raise RpcError(-32602, 'Mailbox routes require both principals')

    @staticmethod
    def _operation_id(operation_id):
        if not valid_id(operation_id):
            raise RpcError(-32602, 'Invalid operation ID')

    @staticmethod
    def _ciphertext(ciphertext):
        if not isinstance(ciphertext, (bytes, bytearray)) or not ciphertext:
            raise RpcError(-32602, 'Ciphertext must be non-empty bytes')
        if len(ciphertext) > MAX_ITEM_CIPHERTEXT:
            raise RpcError(-32602, 'Ciphertext exceeds the mailbox item limit')
        return bytes(ciphertext)

    @staticmethod
    def _expires_at(expires_at):
        if type(expires_at) not in (int, float) or not math.isfinite(expires_at) or expires_at <= 0:
            raise RpcError(-32602, 'Invalid expiry')

    @staticmethod
    def _pairing_id(value):
        try:
            if isinstance(value, str) and len(value) == 36 and str(UUID(value)) == value:
                return value
        except ValueError:
            pass
        raise ValueError('Invalid pairing ID')


__all__ = ['MailboxStore']
