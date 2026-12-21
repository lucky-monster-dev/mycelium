import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

from mycelium_protocol import RpcError, is_reserved_turn, task_correlation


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
    dispatch_state TEXT NOT NULL DEFAULT 'not_started',
    dispatch_proof TEXT,
    retry_disposition TEXT NOT NULL DEFAULT 'auto_safe',
    native_identity TEXT,
    descriptor_digest TEXT,
    generation INTEGER NOT NULL DEFAULT 0,
    cancel_disposition TEXT,
    result TEXT, failure TEXT, late_result TEXT, late_native_ref TEXT,
    UNIQUE(sender, destination, operation_id)
);
CREATE INDEX task_schedule ON tasks (state, attempt_deadline);
CREATE TABLE callback_evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT NOT NULL,
    operation_id TEXT, attempt_id TEXT, native_ref TEXT, native_identity TEXT,
    payload_digest TEXT, generation INTEGER, callback_state TEXT,
    result TEXT, accepted INTEGER NOT NULL DEFAULT 0, reason TEXT NOT NULL,
    recorded_at REAL NOT NULL
);
'''
MAX_ATTEMPTS = 2
MAX_TTL = 3600
ATTEMPT_TIMEOUT = 60
RECOVERY_WINDOW = 5
MAX_TASKS = 2_000
CAPABILITIES = {'message', 'consult', 'group.consult', 'status.read', 'cancel', 'pull'}
SCHEMA_VERSION = 3
LEGACY_SCHEMA_VERSION = 2
IN_FLIGHT_STATES = ('submitted', 'working', 'cancel_pending')


class Journal:
    def __init__(self, path, epoch, profile='node/default', clock=None):
        self.path = Path(path).resolve()
        self.epoch = epoch
        self.profile = profile
        self.clock = clock or __import__('time').time
        # ReceiverJournal and other specialized journal layouts own their
        # schema/version checks.  Only the plain direct Journal uses the v2
        # -> v3 migration below; calling it on a specialized layout would
        # reject its own user_version before its transaction guard can run.
        if type(self) is Journal:
            self._migrate_legacy()
        with self.transaction():
            pass

    def _migrate_legacy(self):
        connection = sqlite3.connect(self.path.as_uri() + '?mode=rw', uri=True)
        try:
            connection.execute('BEGIN IMMEDIATE')
            version = connection.execute('PRAGMA user_version').fetchone()[0]
            if version == SCHEMA_VERSION:
                return
            if version != LEGACY_SCHEMA_VERSION:
                raise ValueError('Unsupported receiver journal format; preserve it for reconciliation')
            if connection.execute('SELECT epoch,profile FROM identity').fetchall() != [(self.epoch, self.profile)]:
                raise ValueError('Receiver identity mismatch')
            columns = {row[1] for row in connection.execute('PRAGMA table_info(tasks)')}
            additions = {
                'dispatch_state': "TEXT NOT NULL DEFAULT 'unknown'",
                'dispatch_proof': 'TEXT',
                'retry_disposition': "TEXT NOT NULL DEFAULT 'manual_reconcile'",
                'native_identity': 'TEXT',
                'descriptor_digest': 'TEXT',
                'generation': 'INTEGER NOT NULL DEFAULT 0',
                'cancel_disposition': 'TEXT',
                'late_result': 'TEXT',
                'late_native_ref': 'TEXT',
            }
            for name, definition in additions.items():
                if name not in columns:
                    connection.execute(f'ALTER TABLE tasks ADD COLUMN {name} {definition}')
            connection.execute('''CREATE TABLE IF NOT EXISTS callback_evidence (
                id INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT NOT NULL,
                operation_id TEXT, attempt_id TEXT, native_ref TEXT,
                native_identity TEXT, payload_digest TEXT, generation INTEGER,
                callback_state TEXT, result TEXT, accepted INTEGER NOT NULL DEFAULT 0,
                reason TEXT NOT NULL, recorded_at REAL NOT NULL
            )''')
            connection.execute('''UPDATE tasks SET
                dispatch_state=CASE WHEN state='completed' THEN 'accepted' ELSE 'unknown' END,
                dispatch_proof=COALESCE(dispatch_proof, 'legacy:v2'),
                retry_disposition=CASE WHEN state IN ('submitted','working','cancel_pending')
                    THEN 'manual_reconcile' ELSE 'forbidden' END,
                native_identity=COALESCE(native_identity, native_ref),
                descriptor_digest=COALESCE(descriptor_digest, digest),
                generation=attempt''')
            connection.execute(f'PRAGMA user_version={SCHEMA_VERSION}')
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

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
            (id,sender,destination,operation_id,digest,operation,text,expires_at,state,
             dispatch_state,retry_disposition,descriptor_digest,generation)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)''',
            (task_id, sender, envelope['destination'], envelope['operation_id'], envelope['digest'],
             envelope['operation'], envelope['text'], envelope['expires_at'], state,
             'accepted' if state == 'completed' else 'not_started',
             'forbidden' if state == 'completed' else 'auto_safe', envelope['digest'], 0))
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

    @staticmethod
    def _record_evidence(connection, task_id, operation_id, attempt_id, native_ref,
                         native_identity, payload_digest, generation, callback_state,
                         result, accepted, reason, recorded_at):
        connection.execute('''INSERT INTO callback_evidence
            (task_id,operation_id,attempt_id,native_ref,native_identity,payload_digest,
             generation,callback_state,result,accepted,reason,recorded_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?)''',
            (task_id, operation_id, attempt_id, native_ref, native_identity,
             payload_digest, generation, callback_state, result, int(accepted), reason,
             recorded_at))

    def _callback_row(self, connection, task_id, attempt_id, *, operation_id=None,
                      native_ref=None, native_identity=None, payload_digest=None,
                      generation=None, callback_state=None, result=None):
        row = connection.execute('SELECT * FROM tasks WHERE id=?', (task_id,)).fetchone()
        if row is None:
            self._record_evidence(connection, task_id, operation_id, attempt_id,
                                  native_ref, native_identity, payload_digest, generation,
                                  callback_state, result, False, 'task_not_found', self.clock())
            return None
        checks = (
            (attempt_id is None or row['attempt_id'] != attempt_id, 'attempt_mismatch'),
            (operation_id is not None and row['operation_id'] != operation_id, 'operation_mismatch'),
            (payload_digest is not None and row['digest'] != payload_digest, 'payload_digest_mismatch'),
            (generation is not None and row['generation'] != generation, 'generation_mismatch'),
            (native_ref is not None and row['native_ref'] is not None and row['native_ref'] != native_ref,
             'native_ref_mismatch'),
            (native_identity is not None and row['native_identity'] is not None
             and row['native_identity'] != native_identity, 'native_identity_mismatch'),
        )
        for mismatch, reason in checks:
            if mismatch:
                self._record_evidence(connection, task_id, operation_id, attempt_id,
                                      native_ref, native_identity, payload_digest, generation,
                                      callback_state, result, False, reason, self.clock())
                return None
        return row

    def authorize_start(self, task_id, attempt_id):
        with self.transaction() as connection:
            row = connection.execute('SELECT * FROM tasks WHERE id=?', (task_id,)).fetchone()
            if (not row or row['attempt_id'] != attempt_id or row['state'] != 'working'
                    or row['native_started'] or row['dispatch_state'] != 'not_started'):
                return False
            now = self.clock()
            if not self.permitted(connection, row['sender'], row['destination'], 'consult'):
                failure = 'grant_revoked'
            elif now >= row['expires_at']:
                failure = 'deadline_expired'
            elif now >= row['attempt_deadline']:
                return False
            else:
                proof = f'journal:authorize_start:{row["generation"]}'
                connection.execute('''UPDATE tasks SET native_started=1,
                    dispatch_state='dispatch_entered', dispatch_proof=?,
                    retry_disposition='same_attempt_observe' WHERE id=? AND attempt_id=?''',
                    (proof, task_id, attempt_id))
                return True
            connection.execute("UPDATE tasks SET state='failed',failure=?,retry_disposition='forbidden' WHERE id=?",
                               (failure, task_id))
            return False

    def cancel(self, sender, task_id, *, can_cancel_native=True, correlation=None):
        with self.transaction() as connection:
            row = connection.execute('SELECT * FROM tasks WHERE id=? AND sender=?', (task_id, sender)).fetchone()
            if not row or not self.permitted(connection, sender, row['destination'], 'status.read'):
                return None
            if correlation is not None and task_correlation(row) != correlation:
                raise RpcError(-32009, 'Correlation mismatch')
            if not self.permitted(connection, sender, row['destination'], 'cancel'):
                raise RpcError(-32050, 'Cancel denied')
            if row['state'] not in ('submitted', 'working'):
                return dict(row)
            if row['state'] == 'working' and (row['native_started'] or row['dispatch_state'] != 'not_started'):
                if not can_cancel_native:
                    connection.execute('''UPDATE tasks SET state='canceled',failure='cancel_unsupported',
                        cancel_disposition='unsupported',retry_disposition='forbidden' WHERE id=?''', (task_id,))
                else:
                    connection.execute("UPDATE tasks SET state='cancel_pending',cancel_disposition='requested' WHERE id=?",
                                       (task_id,))
            else:
                connection.execute("UPDATE tasks SET state='canceled',cancel_disposition='confirmed',retry_disposition='forbidden' WHERE id=?",
                                   (task_id,))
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
            if row['retry_disposition'] != 'auto_safe':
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
                connection.execute("UPDATE tasks SET state='failed',failure=?,retry_disposition='forbidden' WHERE id=?",
                                   (failure, task_id))
                return None
            connection.execute("""UPDATE tasks SET attempt=attempt+1, attempt_id=?, attempt_deadline=?,
                recovery_after=?, native_ref=NULL, native_identity=NULL, native_started=0,
                observation_version=0, dispatch_state='not_started', dispatch_proof=NULL,
                retry_disposition='auto_safe', generation=generation+1, state='working' WHERE id=?""",
                (str(uuid4()), min(transaction_now + ATTEMPT_TIMEOUT, row['expires_at']),
                 transaction_now + RECOVERY_WINDOW, task_id))
            return dict(connection.execute('SELECT * FROM tasks WHERE id=?', (task_id,)).fetchone())

    def pre_dispatch_retry(self, task_id, attempt_id, proof, *, operation_id=None,
                           native_identity=None, payload_digest=None, generation=None):
        with self.transaction() as connection:
            row = self._callback_row(connection, task_id, attempt_id, operation_id=operation_id,
                                     native_identity=native_identity, payload_digest=payload_digest,
                                     generation=generation, callback_state='not_started')
            if row is None or row['state'] != 'working' or not proof:
                return False
            updated = connection.execute('''UPDATE tasks SET state='submitted',native_started=0,
                dispatch_state='not_started',dispatch_proof=?,retry_disposition='auto_safe',
                recovery_after=?,attempt_deadline=NULL WHERE id=? AND attempt_id=?
                AND state='working' AND dispatch_state='dispatch_entered' ''',
                (proof, self.clock(), task_id, attempt_id))
            return updated.rowcount == 1

    def record_unknown(self, task_id, attempt_id, *, operation_id=None, native_ref=None,
                       native_identity=None, payload_digest=None, generation=None,
                       dispatch_proof=None, callback_state='unknown'):
        with self.transaction() as connection:
            row = self._callback_row(connection, task_id, attempt_id, operation_id=operation_id,
                                     native_ref=native_ref, native_identity=native_identity,
                                     payload_digest=payload_digest, generation=generation,
                                     callback_state=callback_state)
            if row is None or row['state'] != 'working':
                return False
            # A manually reserved attempt has not crossed the durable native
            # dispatch boundary yet.  A missing/unknown observation alone is
            # not evidence that it was sent, so leave the slot auto-safe and
            # let claim() perform the single CAS-protected recovery.
            if (row['dispatch_state'] == 'not_started' and not row['native_started']
                    and native_ref is None and not dispatch_proof):
                return False
            if row['dispatch_state'] == 'unknown' or row['retry_disposition'] == 'manual_reconcile':
                return False
            connection.execute('''UPDATE tasks SET dispatch_state='unknown',dispatch_proof=COALESCE(?,dispatch_proof),
                retry_disposition='manual_reconcile',native_ref=COALESCE(native_ref,?),
                native_identity=COALESCE(native_identity,?),native_started=1
                WHERE id=? AND attempt_id=? AND state='working' ''',
                (dispatch_proof, native_ref, native_identity or native_ref, task_id, attempt_id))
            return True

    def record_deferred(self, task_id, attempt_id, *, operation_id=None, native_ref=None,
                        native_identity=None, payload_digest=None, generation=None):
        with self.transaction() as connection:
            row = self._callback_row(connection, task_id, attempt_id, operation_id=operation_id,
                                     native_ref=native_ref, native_identity=native_identity,
                                     payload_digest=payload_digest, generation=generation,
                                     callback_state='deferred')
            if row is None or row['state'] != 'working':
                return False
            if row['attempt_deadline'] is not None and self.clock() >= row['attempt_deadline']:
                connection.execute('''UPDATE tasks SET dispatch_state='unknown',
                    dispatch_proof='deadline:deferred',retry_disposition='manual_reconcile',
                    native_started=1 WHERE id=? AND attempt_id=? AND state='working' ''',
                    (task_id, attempt_id))
            else:
                connection.execute('''UPDATE tasks SET dispatch_state='dispatched',
                    retry_disposition='same_attempt_observe',native_ref=COALESCE(native_ref,?),
                    native_identity=COALESCE(native_identity,?) WHERE id=? AND attempt_id=?
                    AND state='working' ''',
                    (native_ref, native_identity or native_ref, task_id, attempt_id))
            return True

    def provider_failed(self, task_id, attempt_id, native_ref, **kwargs):
        return self.record_unknown(task_id, attempt_id, native_ref=native_ref,
                                   callback_state='provider_failed', **kwargs)

    def record_native(self, task_id, attempt_id, native_ref, **kwargs):
        with self.transaction() as connection:
            row = self._callback_row(connection, task_id, attempt_id, native_ref=native_ref,
                                     callback_state='running', **kwargs)
            if row is None or row['state'] not in ('working', 'cancel_pending'):
                return False
            updated = connection.execute('''UPDATE tasks SET native_ref=?,native_identity=?,
                dispatch_state='accepted',retry_disposition='same_attempt_observe',
                observation_version=observation_version+1
                WHERE id=? AND attempt_id=? AND state IN ('working','cancel_pending')
                AND (native_ref IS NULL OR native_ref=?)''',
                (native_ref, kwargs.get('native_identity') or native_ref, task_id, attempt_id, native_ref))
            return updated.rowcount == 1

    def confirm_cancel(self, task_id, attempt_id):
        with self.transaction() as connection:
            updated = connection.execute("""UPDATE tasks SET state='canceled',
                cancel_disposition='confirmed',retry_disposition='forbidden',native_started=0
                WHERE id=? AND attempt_id=? AND state='cancel_pending'""", (task_id, attempt_id))
            return updated.rowcount == 1

    def cancel_unknown(self, task_id, attempt_id, disposition='unknown'):
        if disposition not in ('unknown', 'unsupported'):
            raise ValueError('Invalid cancellation disposition')
        with self.transaction() as connection:
            updated = connection.execute("""UPDATE tasks SET state='canceled',
                failure=?,cancel_disposition=?,retry_disposition='forbidden'
                WHERE id=? AND attempt_id=? AND state='cancel_pending'""",
                ('cancel_' + disposition, disposition, task_id, attempt_id))
            return updated.rowcount == 1

    def record_late_result(self, task_id, attempt_id, result, native_ref, **kwargs):
        with self.transaction() as connection:
            row = self._callback_row(connection, task_id, attempt_id, native_ref=native_ref,
                                     callback_state='late_result', result=result, **kwargs)
            if row is None:
                return False
            self._record_evidence(connection, task_id, row['operation_id'], attempt_id, native_ref,
                                  kwargs.get('native_identity') or native_ref,
                                  kwargs.get('payload_digest') or row['digest'],
                                  kwargs.get('generation', row['generation']), 'late_result', result,
                                  True, 'canceled_operation', self.clock())
            connection.execute('''UPDATE tasks SET late_result=?,late_native_ref=?
                WHERE id=? AND attempt_id=? AND state IN ('cancel_pending','canceled') ''',
                (result, native_ref, task_id, attempt_id))
            return True

    def complete(self, task_id, attempt_id, result, native_ref, **kwargs):
        with self.transaction() as connection:
            row = self._callback_row(connection, task_id, attempt_id, native_ref=native_ref,
                                     callback_state='completed', result=result, **kwargs)
            if row is None or row['state'] != 'working':
                if row is not None and row['state'] in ('cancel_pending', 'canceled'):
                    self._record_evidence(connection, task_id, row['operation_id'], attempt_id,
                                          native_ref, kwargs.get('native_identity') or native_ref,
                                          kwargs.get('payload_digest') or row['digest'],
                                          kwargs.get('generation', row['generation']), 'completed', result,
                                          True, 'cancel_fence', self.clock())
                    connection.execute('''UPDATE tasks SET late_result=?,late_native_ref=?
                        WHERE id=? AND attempt_id=? AND state IN ('cancel_pending','canceled')''',
                        (result, native_ref, task_id, attempt_id))
                return False
            if row['dispatch_state'] == 'not_started' or not native_ref:
                return False
            if row['dispatch_state'] == 'unknown' and (
                    row['dispatch_proof'] == 'legacy:v2' or not kwargs.get('native_identity')
                    or any(kwargs.get(k) is None for k in ('operation_id','payload_digest','generation'))):
                self._record_evidence(connection, task_id, row['operation_id'], attempt_id,
                                      native_ref, kwargs.get('native_identity'), kwargs.get('payload_digest'),
                                      kwargs.get('generation'), 'completed', result, False, 'incomplete_proof', self.clock())
                return False
            updated = connection.execute("""UPDATE tasks SET state='completed',result=?,native_ref=?,
                native_identity=?,dispatch_state='accepted',retry_disposition='forbidden',native_started=0
                WHERE id=? AND attempt_id=? AND state='working'
                AND (native_ref IS NULL OR native_ref=?)""",
                (result, native_ref, kwargs.get('native_identity') or native_ref,
                 task_id, attempt_id, native_ref))
            return updated.rowcount == 1
