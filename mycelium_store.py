import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

from mycelium_protocol import RpcError, is_reserved_turn


SCHEMA = '''
CREATE TABLE identity (epoch TEXT NOT NULL, profile TEXT NOT NULL);
CREATE TABLE grants (
    sender TEXT NOT NULL, destination TEXT NOT NULL, capability TEXT NOT NULL,
    PRIMARY KEY (sender, destination, capability)
);
CREATE TABLE tasks (
    id TEXT PRIMARY KEY, sender TEXT NOT NULL, destination TEXT NOT NULL,
    operation_id TEXT NOT NULL, digest TEXT NOT NULL, operation TEXT NOT NULL,
    text TEXT NOT NULL, expires_at INTEGER NOT NULL, state TEXT NOT NULL,
    attempt INTEGER NOT NULL DEFAULT 0, attempt_id TEXT, attempt_deadline REAL,
    recovery_after REAL, native_ref TEXT, native_started INTEGER NOT NULL DEFAULT 0,
    observation_version INTEGER NOT NULL DEFAULT 0,
    result TEXT, failure TEXT, UNIQUE(sender, destination, operation_id)
);
CREATE INDEX task_schedule ON tasks (state, attempt_deadline);
'''
MAX_ATTEMPTS = 2
MAX_TTL = 3600
ATTEMPT_TIMEOUT = 60
RECOVERY_WINDOW = 5
MAX_TASKS = 2_000
CAPABILITIES = {'message', 'consult', 'group.consult', 'status.read', 'cancel', 'pull'}
SCHEMA_VERSION = 2


class Journal:
    def __init__(self, path, epoch, profile='node/default', clock=None):
        self.path = Path(path).resolve()
        self.epoch = epoch
        self.profile = profile
        self.clock = clock or __import__('time').time
        with self.transaction():
            pass

    @classmethod
    def initialize(cls, path, epoch, profile='node/default', clock=None):
        path = Path(path)
        with path.open('xb'):
            pass
        connection = sqlite3.connect(path)
        try:
            connection.executescript('BEGIN IMMEDIATE;\n' + SCHEMA)
            connection.execute(f'PRAGMA user_version={SCHEMA_VERSION}')
            connection.execute('INSERT INTO identity VALUES (?,?)', (epoch, profile))
            connection.commit()
        finally:
            connection.close()
        return cls(path, epoch, profile, clock=clock)

    @contextmanager
    def transaction(self):
        connection = sqlite3.connect(self.path.as_uri() + '?mode=rw', uri=True)
        connection.row_factory = sqlite3.Row
        try:
            connection.execute('BEGIN IMMEDIATE')
            if connection.execute('PRAGMA user_version').fetchone()[0] != SCHEMA_VERSION:
                raise ValueError('Unsupported receiver journal format; preserve it for reconciliation')
            identity = connection.execute('SELECT epoch, profile FROM identity').fetchall()
            if [(row['epoch'], row['profile']) for row in identity] != [(self.epoch, self.profile)]:
                raise ValueError('Journal epoch does not match the node identity')
            yield connection
            connection.commit()
        finally:
            connection.close()

    def set_grant(self, sender, destination, capability, allowed):
        if str(sender).startswith('pair:'):
            raise ValueError('Manage paired grants through pairing')
        if capability not in CAPABILITIES:
            raise ValueError('Unknown capability')
        with self.transaction() as connection:
            if allowed:
                connection.execute('INSERT OR IGNORE INTO grants VALUES (?,?,?)', (sender, destination, capability))
            else:
                connection.execute('DELETE FROM grants WHERE sender=? AND destination=? AND capability=?',
                                   (sender, destination, capability))

    @contextmanager
    def dispatch_owner(self):
        path = self.path.with_name(self.path.name + '.dispatch-lock')
        with path.open('a+b') as handle:
            handle.seek(0)
            if os.name == 'nt':
                import msvcrt
                def lock():
                    msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                def unlock():
                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                def lock():
                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                def unlock():
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            try:
                lock()
            except OSError as error:
                if error.errno not in (11, 13):
                    raise
                yield False
                return
            try:
                yield True
            finally:
                unlock()

    @staticmethod
    def permitted(connection, sender, destination, capability):
        return connection.execute('SELECT 1 FROM grants WHERE sender=? AND destination=? AND capability=?',
                                  (sender, destination, capability)).fetchone() is not None

    def accept(self, sender, envelope, now):
        with self.transaction() as connection:
            row, _ = self._accept(connection, sender, envelope)
            return row

    def _accept(self, connection, sender, envelope):
        """Return the task and its acceptance time, or None for a replay."""
        if envelope['receiver_epoch'] != self.epoch:
            raise RpcError(-32009, 'Receiver epoch changed')
        if envelope['operation'] == 'consult' and is_reserved_turn(envelope['text']):
            raise RpcError(-32050, 'Reserved room payload requires a dedicated network receiver')
        destination = envelope['destination']
        if not self.permitted(connection, sender, destination, 'status.read'):
            raise RpcError(-32050, 'Receipt access denied')
        existing = connection.execute('SELECT * FROM tasks WHERE sender=? AND destination=? AND operation_id=?',
                                      (sender, envelope['destination'], envelope['operation_id'])).fetchone()
        if existing:
            if existing['digest'] != envelope['digest']:
                raise RpcError(-32009, 'Operation ID already has a different payload')
            return dict(existing), None
        if not self.permitted(connection, sender, destination, envelope['operation']):
            raise RpcError(-32050, 'Send denied')
        transaction_now = self.clock()
        if not transaction_now < envelope['expires_at'] <= transaction_now + MAX_TTL:
            raise RpcError(-32602, 'Request expiry outside the acceptance window')
        if connection.execute('SELECT count(*) FROM tasks').fetchone()[0] >= MAX_TASKS:
            raise RpcError(-32010, 'Journal is full')
        task_id = str(uuid4())
        state = 'completed' if envelope['operation'] == 'message' else 'submitted'
        connection.execute('''INSERT INTO tasks
            (id,sender,destination,operation_id,digest,operation,text,expires_at,state)
            VALUES (?,?,?,?,?,?,?,?,?)''',
            (task_id, sender, envelope['destination'], envelope['operation_id'], envelope['digest'],
             envelope['operation'], envelope['text'], envelope['expires_at'], state))
        return dict(connection.execute('SELECT * FROM tasks WHERE id=?', (task_id,)).fetchone()), transaction_now

    def lookup(self, sender, task_id):
        with self.transaction() as connection:
            row = connection.execute('SELECT * FROM tasks WHERE id=? AND sender=?', (task_id, sender)).fetchone()
            return dict(row) if row and self.permitted(connection, sender, row['destination'], 'status.read') else None

    def find_receipt(self, sender, operation_id, *, consult_probe=False):
        with self.transaction() as connection:
            if not self.permitted(connection, sender, self.profile, 'status.read'):
                if consult_probe:
                    raise RpcError(-32050, 'Receipt access denied')
                return None
            row = connection.execute('SELECT * FROM tasks WHERE sender=? AND destination=? AND operation_id=?',
                                     (sender, self.profile, operation_id)).fetchone()
            if consult_probe and row and row['operation'] != 'consult':
                raise RpcError(-32009, 'Operation ID already has a different operation')
            if consult_probe and not row and not self.permitted(connection, sender, self.profile, 'consult'):
                raise RpcError(-32050, 'Consult access denied')
            return dict(row) if row else None

    def authorize_start(self, task_id, attempt_id):
        with self.transaction() as connection:
            row = connection.execute('SELECT * FROM tasks WHERE id=?', (task_id,)).fetchone()
            if not row or row['attempt_id'] != attempt_id or row['state'] != 'working' or row['native_started']:
                return False
            now = self.clock()
            if not self.permitted(connection, row['sender'], row['destination'], 'consult'):
                failure = 'grant_revoked'
            elif now >= row['expires_at']:
                failure = 'deadline_expired'
            elif now >= row['attempt_deadline']:
                return False
            else:
                connection.execute('UPDATE tasks SET native_started=1 WHERE id=?', (task_id,))
                return True
            connection.execute("UPDATE tasks SET state='failed',failure=? WHERE id=?", (failure, task_id))
            return False

    def cancel(self, sender, task_id, *, can_cancel_native=True):
        with self.transaction() as connection:
            row = connection.execute('SELECT * FROM tasks WHERE id=? AND sender=?', (task_id, sender)).fetchone()
            if not row or not self.permitted(connection, sender, row['destination'], 'status.read'):
                return None
            if not self.permitted(connection, sender, row['destination'], 'cancel'):
                raise RpcError(-32050, 'Cancel denied')
            if row['state'] == 'working' and row['native_started'] and not can_cancel_native:
                raise RpcError(-32002, 'Cancellation of a started attempt is not supported by this adapter')
            connection.execute("""UPDATE tasks SET state=CASE native_started WHEN 0 THEN 'canceled'
                ELSE 'cancel_pending' END WHERE id=? AND sender=? AND state IN ('submitted','working')""",
                (task_id, sender))
            row = connection.execute('SELECT * FROM tasks WHERE id=? AND sender=?', (task_id, sender)).fetchone()
            return dict(row) if row else None

    def candidates(self):
        with self.transaction() as connection:
            return [dict(row) for row in connection.execute(
                "SELECT * FROM tasks WHERE state IN ('submitted','working','cancel_pending') ORDER BY rowid")]

    def claim(self, task_id, expected_attempt_id, now, *, lost=False, observation_version=None):
        with self.transaction() as connection:
            transaction_now = self.clock()
            row = connection.execute('SELECT * FROM tasks WHERE id=?', (task_id,)).fetchone()
            if not row or row['attempt_id'] != expected_attempt_id or row['state'] not in ('submitted', 'working'):
                return None
            if (row['state'] == 'submitted' and row['attempt'] and
                    transaction_now < min(row['recovery_after'], row['expires_at'])):
                return None
            if row['state'] == 'working' and transaction_now < row['attempt_deadline']:
                if not lost or transaction_now < row['recovery_after'] or row['attempt'] >= MAX_ATTEMPTS:
                    return None
                if observation_version is not None and row['observation_version'] != observation_version:
                    return None
            failure = None
            if not self.permitted(connection, row['sender'], row['destination'], 'consult'):
                failure = 'grant_revoked'
            elif row['attempt'] >= MAX_ATTEMPTS:
                failure = 'attempts_exhausted'
            elif row['expires_at'] <= transaction_now:
                failure = 'deadline_expired'
            if failure:
                connection.execute("UPDATE tasks SET state='failed',failure=? WHERE id=?", (failure, task_id))
                return None
            connection.execute("""UPDATE tasks SET attempt=attempt+1, attempt_id=?, attempt_deadline=?,
                recovery_after=?, native_ref=NULL, native_started=0, observation_version=0, state='working' WHERE id=?""",
                (str(uuid4()), min(transaction_now + ATTEMPT_TIMEOUT, row['expires_at']),
                 transaction_now + RECOVERY_WINDOW, task_id))
            return dict(connection.execute('SELECT * FROM tasks WHERE id=?', (task_id,)).fetchone())

    def provider_failed(self, task_id, attempt_id, native_ref):
        # A terminal notice ends this attempt. Keep the original operation and
        # budget through restart; only claim() may allocate the next attempt.
        with self.transaction() as connection:
            updated = connection.execute("""UPDATE tasks SET
                state=CASE WHEN state='cancel_pending' THEN 'canceled'
                           WHEN attempt>=? THEN 'failed' ELSE 'submitted' END,
                failure=CASE WHEN state='working' AND attempt>=? THEN 'attempts_exhausted' END,
                native_ref=?,native_started=0
                WHERE id=? AND attempt_id=? AND state IN ('working','cancel_pending')
                AND (native_ref IS NULL OR native_ref=?)""",
                (MAX_ATTEMPTS, MAX_ATTEMPTS, native_ref, task_id, attempt_id, native_ref))
            return updated.rowcount == 1

    def record_native(self, task_id, attempt_id, native_ref):
        with self.transaction() as connection:
            updated = connection.execute("""UPDATE tasks SET native_ref=?,observation_version=observation_version+1
                WHERE id=? AND attempt_id=? AND state IN ('working','cancel_pending')
                AND (native_ref IS NULL OR native_ref=?)""", (native_ref, task_id, attempt_id, native_ref))
            return updated.rowcount == 1

    def confirm_cancel(self, task_id, attempt_id):
        with self.transaction() as connection:
            updated = connection.execute("""UPDATE tasks SET state='canceled'
                WHERE id=? AND attempt_id=? AND state='cancel_pending'""", (task_id, attempt_id))
            return updated.rowcount == 1

    def complete(self, task_id, attempt_id, result, native_ref):
        with self.transaction() as connection:
            updated = connection.execute("""UPDATE tasks SET state='completed',result=?,native_ref=?
                WHERE id=? AND attempt_id=? AND state IN ('working','cancel_pending')
                AND (native_ref IS NULL OR native_ref=?)""",
                (result, native_ref, task_id, attempt_id, native_ref))
            return updated.rowcount == 1
