"""Internal S3e receiver; the host supplies a suspend-inclusive boot clock."""

import math
import json
import re
import sqlite3
import time
from contextlib import contextmanager
from functools import lru_cache
from pathlib import Path
from uuid import uuid4

from mycelium_node import MyceliumNode
from mycelium_pairing import PAIRING_SCHEMA, PairingStore
from mycelium_protocol import (EPOCH, PROFILE, RpcError, task_correlation, is_group_turn, is_reserved_turn,
                               parse_envelope, parse_group_turn, valid_id)
from mycelium_store import ATTEMPT_TIMEOUT, MAX_ATTEMPTS, MAX_TASKS, MAX_TTL, RECOVERY_WINDOW, SCHEMA, Journal


_APPLICATION = 0x4D595245
_VERSION = 1
_RECEIVER_SCHEMA = PAIRING_SCHEMA + ''';
CREATE TABLE receiver_clock (
    id INTEGER PRIMARY KEY CHECK(id=1), effective REAL NOT NULL, generation INTEGER NOT NULL,
    domain TEXT NOT NULL, elapsed REAL NOT NULL, live INTEGER NOT NULL CHECK(live IN (0,1))
);
CREATE TABLE receiver_policy (
    id INTEGER PRIMARY KEY CHECK(id=1),
    group_enabled INTEGER NOT NULL CHECK(group_enabled IN (0,1))
);
CREATE TABLE operation_proof (task_id TEXT PRIMARY KEY, generation INTEGER NOT NULL);
'''
_SCHEMA = SCHEMA + _RECEIVER_SCHEMA
_LEGACY_SCHEMA = '''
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
''' + _RECEIVER_SCHEMA


def _layout(connection):
    return [tuple(row) for row in connection.execute(
        'SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name')]


@lru_cache(maxsize=2)
def _expected_layout(schema=_SCHEMA):
    connection = sqlite3.connect(':memory:')
    try:
        connection.executescript(schema)
        return _layout(connection)
    finally:
        connection.close()


def _upgrade_legacy_layout(connection):
    definitions = {name: sql for _, name, _, sql in _expected_layout()}
    columns = [row[1] for row in connection.execute('PRAGMA table_info(tasks)')]
    quoted = ','.join(columns)
    connection.execute('DROP INDEX task_schedule')
    connection.execute('ALTER TABLE tasks RENAME TO tasks_s3e_v1')
    connection.execute(definitions['tasks'])
    connection.execute(f'INSERT INTO tasks ({quoted}) SELECT {quoted} FROM tasks_s3e_v1')
    connection.execute('DROP TABLE tasks_s3e_v1')
    connection.execute(definitions['task_schedule'])
    connection.execute(definitions['callback_evidence'])
    connection.execute('''UPDATE tasks SET generation=attempt,descriptor_digest=digest,native_identity=native_ref,
        dispatch_state=CASE WHEN state='completed' THEN 'accepted'
                            WHEN native_ref IS NOT NULL AND state='submitted' THEN 'unknown'
                            WHEN native_started=1 THEN 'dispatch_entered' ELSE 'not_started' END,
        retry_disposition=CASE WHEN state NOT IN ('submitted','working','cancel_pending') THEN 'forbidden'
                               WHEN native_ref IS NOT NULL AND state='submitted' THEN 'manual_reconcile'
                               WHEN native_started=1 THEN 'same_attempt_observe' ELSE 'auto_safe' END,
        cancel_disposition=CASE WHEN state='cancel_pending' THEN 'requested' END''')
    if _layout(connection) != _expected_layout():
        raise ValueError('Unsupported S3e receiver journal; no migration')


def _seconds(value):
    return type(value) in (int, float) and abs(value) < 2**53 and math.isfinite(value)


def _sources(trusted_clock, wall):
    try:
        sample = trusted_clock()
        wall_now = wall()
    except Exception:
        return None
    if not isinstance(sample, tuple) or len(sample) != 2 or not _seconds(wall_now):
        return None
    domain, elapsed = sample
    if (not isinstance(domain, str) or not domain or '\x00' in domain
            or not _seconds(elapsed) or elapsed < 0):
        return None
    try:
        domain.encode('utf-8')
    except UnicodeError:
        return None
    return domain, float(elapsed), float(wall_now)


class ReceiverJournal(Journal):
    def __init__(self, path, epoch, profile='node/default', *, trusted_clock, wall=time.time,
                 group_enabled=False):
        if not callable(trusted_clock) or not callable(wall):
            raise ValueError('Expected receiver clock sources')
        self.trusted_clock = trusted_clock
        if type(group_enabled) is not bool:
            raise ValueError('group_enabled must be a boolean')
        self.group_enabled = group_enabled
        super().__init__(path, epoch, profile, clock=wall)
        with self.transaction() as connection:
            persisted = bool(connection.execute(
                'SELECT group_enabled FROM receiver_policy WHERE id=1').fetchone()[0])
        if group_enabled and not persisted:
            raise PermissionError('Receiver was not initialized with group mode')

    @classmethod
    def initialize(cls, path, epoch, profile='node/default', *, trusted_clock, wall=time.time,
                   group_enabled=False):
        if (not isinstance(epoch, str) or not EPOCH.fullmatch(epoch)
                or not isinstance(profile, str) or not PROFILE.fullmatch(profile)):
            raise ValueError('Invalid receiver identity')
        sample = _sources(trusted_clock, wall)
        if sample is None:
            raise ValueError('Trusted receiver clock required for initialization')
        domain, elapsed, wall_now = sample
        path = Path(path)
        with path.open('xb'):
            pass
        connection = sqlite3.connect(path)
        try:
            connection.executescript('BEGIN IMMEDIATE;\n' + _SCHEMA)
            connection.execute(f'PRAGMA application_id={_APPLICATION}')
            connection.execute(f'PRAGMA user_version={_VERSION}')
            connection.execute('INSERT INTO identity VALUES (?,?)', (epoch, profile))
            connection.execute('INSERT INTO receiver_clock VALUES (1,?,1,?,?,1)', (wall_now, domain, elapsed))
            connection.execute('INSERT INTO receiver_policy VALUES (1,?)', (int(group_enabled),))
            connection.commit()
        finally:
            connection.close()
        return cls(path, epoch, profile, trusted_clock=trusted_clock, wall=wall,
                   group_enabled=group_enabled)

    @contextmanager
    def transaction(self):
        connection = sqlite3.connect(self.path.as_uri() + '?mode=rw', uri=True)
        connection.row_factory = sqlite3.Row
        try:
            connection.execute('BEGIN IMMEDIATE')
            if (connection.execute('PRAGMA application_id').fetchone()[0] != _APPLICATION
                    or connection.execute('PRAGMA user_version').fetchone()[0] != _VERSION):
                raise ValueError('Unsupported S3e receiver journal; no migration')
            layout = _layout(connection)
            legacy = layout != _expected_layout()
            if legacy and layout != _expected_layout(_LEGACY_SCHEMA):
                raise ValueError('Unsupported S3e receiver journal; no migration')
            if [tuple(row) for row in connection.execute('SELECT epoch,profile FROM identity')] != [
                    (self.epoch, self.profile)]:
                raise ValueError('Journal epoch or profile does not match the node identity')
            if legacy:
                if self.group_enabled and not connection.execute(
                        'SELECT group_enabled FROM receiver_policy WHERE id=1').fetchone()[0]:
                    raise PermissionError('Receiver was not initialized with group mode')
                _upgrade_legacy_layout(connection)
            yield connection
            connection.commit()
        finally:
            connection.close()

    @staticmethod
    def permitted(connection, sender, destination, capability):
        if not isinstance(sender, str) or not sender.startswith('pair:'):
            return False
        return connection.execute('''SELECT 1 FROM pairings JOIN grants ON grants.sender=?
            WHERE pairing_id=? AND state='paired' AND verifier IS NOT NULL
            AND destination=? AND capability=?''', (sender, sender[5:], destination, capability)).fetchone() is not None

    def _clock_sample(self, connection):
        effective, generation, domain, elapsed, live = connection.execute(
            'SELECT effective,generation,domain,elapsed,live FROM receiver_clock WHERE id=1').fetchone()
        sample = _sources(self.trusted_clock, self.clock)
        advanced = effective
        if sample is not None and sample[0] == domain:
            advanced = effective + (sample[1] - elapsed)
            if sample[1] < elapsed or not _seconds(advanced):
                sample = None
        if live and (sample is None or sample[0] != domain):
            generation += 1
            connection.execute("""UPDATE tasks SET state='failed',failure='proof_lost',retry_disposition='forbidden'
                WHERE state IN ('submitted','working','cancel_pending')""")
        if sample is None:
            connection.execute('UPDATE receiver_clock SET generation=?,live=0 WHERE id=1', (generation,))
            return None
        domain, elapsed, wall_now = sample
        effective = max(advanced, wall_now)
        connection.execute('UPDATE receiver_clock SET effective=?,generation=?,domain=?,elapsed=?,live=1 WHERE id=1',
                           (effective, generation, domain, elapsed))
        return wall_now, effective, generation

    def effective_now(self):
        with self.transaction() as connection:
            sample = self._clock_sample(connection)
        return sample[1] if sample is not None else math.inf

    def clock_sample(self, sender):
        with self.transaction() as connection:
            if not self._can_consult(connection, sender, self.profile):
                raise RpcError(-32050, 'Clock sample access denied')
            sample = self._clock_sample(connection)
        if sample is None:
            raise RpcError(-32002, 'Trusted receiver clock unavailable')
        return dict(wall=sample[0], effective=sample[1], profile=self.profile, epoch=self.epoch)

    def _can_consult(self, connection, sender, destination):
        return (self.permitted(connection, sender, destination, 'consult')
                and self.permitted(connection, sender, destination, 'status.read'))

    def _can_group(self, connection, sender, destination):
        return (self.group_enabled and self._can_consult(connection, sender, destination)
                and self.permitted(connection, sender, destination, 'group.consult'))

    def _can_run(self, connection, row):
        if is_group_turn(row['text']):
            return self._can_group(connection, row['sender'], row['destination'])
        if is_reserved_turn(row['text']):
            # Legacy room turns were admitted before group hardening. Keep
            # their durable receipt/recovery path readable; new room turns
            # are rejected by _accept before a task is created.
            return self._can_consult(connection, row['sender'], row['destination'])
        return self._can_consult(connection, row['sender'], row['destination'])

    def _authorized_task(self, connection, sender, row):
        if row is None or row['sender'] != sender or not self.permitted(connection, sender, row['destination'], 'status.read'):
            return False
        return not is_reserved_turn(row['text']) or self._can_run(connection, row)

    def group_check(self, sender, params):
        if (not isinstance(params, dict)
                or set(params) != {'profile', 'epoch', 'pairing_id', 'operation_id', 'digest'}
                or params['profile'] != self.profile or params['epoch'] != self.epoch
                or params['pairing_id'] != sender.removeprefix('pair:')
                or not valid_id(params['operation_id'])
                or not isinstance(params['digest'], str)
                or not re.fullmatch(r'[0-9a-f]{64}', params['digest'])):
            raise RpcError(-32602, 'Invalid GroupCheck')
        with self.transaction() as connection:
            if not self._can_group(connection, sender, self.profile):
                raise RpcError(-32050, 'Group consultation denied')
            row = connection.execute(
                'SELECT operation_id,digest,text FROM tasks WHERE sender=? AND destination=? AND operation_id=?',
                (sender, self.profile, params['operation_id'])).fetchone()
            if row is not None and (row['digest'] != params['digest'] or not is_group_turn(row['text'])):
                raise RpcError(-32009, 'Operation ID already has a different group payload')
        return dict(ok=True, profile=self.profile, epoch=self.epoch,
                    pairing_id=params['pairing_id'], operation_id=params['operation_id'],
                    digest=params['digest'])

    @staticmethod
    def _task_row(connection, task_id):
        return connection.execute('SELECT * FROM tasks WHERE id=?', (task_id,)).fetchone()

    def _proof(self, connection, row, sample):
        generation = connection.execute('SELECT generation FROM operation_proof WHERE task_id=?',
                                        (row['id'],)).fetchone()
        if sample is not None and generation is not None and generation[0] == sample[2]:
            return True
        connection.execute("""UPDATE tasks SET state='failed',failure='proof_lost',retry_disposition='forbidden'
            WHERE id=? AND state IN ('submitted','working','cancel_pending')""", (row['id'],))
        return False

    def accept(self, sender, envelope, now=None):
        with self.transaction() as connection:
            try:
                row, _ = self._accept(connection, sender, envelope)
            except RpcError as error:
                rejection = error
            else:
                return row
        raise rejection

    def _accept(self, connection, sender, envelope):
        if envelope['receiver_epoch'] != self.epoch:
            raise RpcError(-32009, 'Receiver epoch changed')
        destination = envelope['destination']
        if destination != self.profile or not self.permitted(connection, sender, destination, 'status.read'):
            raise RpcError(-32050, 'Receipt access denied')
        existing = connection.execute('SELECT * FROM tasks WHERE sender=? AND destination=? AND operation_id=?',
                                      (sender, destination, envelope['operation_id'])).fetchone()
        if existing:
            if existing['digest'] != envelope['digest']:
                raise RpcError(-32009, 'Operation ID already has a different payload')
            if not self._authorized_task(connection, sender, existing):
                raise RpcError(-32050, 'Group consultation denied')
            self._proof(connection, existing, self._clock_sample(connection))
            return dict(self._task_row(connection, existing['id'])), None
        is_group = envelope['operation'] == 'consult' and is_reserved_turn(envelope['text'])
        if is_group:
            if not self._can_group(connection, sender, destination):
                raise RpcError(-32050, 'Group consultation is disabled on this receiver')
            try:
                parse_group_turn(envelope['text'])
            except ValueError as error:
                raise RpcError(-32602, str(error)) from None
        required = 'group.consult' if is_group else envelope['operation']
        if not self.permitted(connection, sender, destination, required):
            raise RpcError(-32050, 'Send denied')
        sample = self._clock_sample(connection)
        if sample is None:
            raise RpcError(-32002, 'Trusted receiver clock unavailable')
        _, effective, generation = sample
        if not effective < envelope['expires_at'] <= effective + MAX_TTL:
            raise RpcError(-32602, 'Request expiry outside the acceptance window')
        if connection.execute('SELECT count(*) FROM tasks').fetchone()[0] >= MAX_TASKS:
            raise RpcError(-32010, 'Journal is full')
        task_id = str(uuid4())
        state = 'completed' if envelope['operation'] == 'message' else 'submitted'
        connection.execute('''INSERT INTO tasks
            (id,sender,destination,operation_id,digest,operation,text,expires_at,state,
             dispatch_state,retry_disposition,descriptor_digest)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?)''',
            (task_id, sender, destination, envelope['operation_id'], envelope['digest'], envelope['operation'],
             envelope['text'], envelope['expires_at'], state,
             'accepted' if state == 'completed' else 'not_started',
             'forbidden' if state == 'completed' else 'auto_safe', envelope['digest']))
        connection.execute('INSERT INTO operation_proof VALUES (?,?)', (task_id, generation))
        return dict(self._task_row(connection, task_id)), effective

    def lookup(self, sender, task_id):
        with self.transaction() as db:
            self._clock_sample(db)
            row = self._task_row(db, task_id)
            return dict(row) if self._authorized_task(db, sender, row) else None

    def find_receipt(self, sender, operation_id, *, consult_probe=False):
        with self.transaction() as db:
            if not self.permitted(db, sender, self.profile, 'status.read'):
                if consult_probe:
                    raise RpcError(-32050, 'Receipt access denied')
                return None
            self._clock_sample(db)
            row = db.execute('SELECT * FROM tasks WHERE sender=? AND destination=? AND operation_id=?',
                             (sender, self.profile, operation_id)).fetchone()
            if row is not None and not self._authorized_task(db, sender, row):
                raise RpcError(-32050, 'Group receipt access denied')
            if consult_probe and row and row['operation'] != 'consult':
                rejection = RpcError(-32009, 'Operation ID already has a different operation')
            elif consult_probe and not row and not self.permitted(db, sender, self.profile, 'consult'):
                rejection = RpcError(-32050, 'Consult access denied')
            else:
                return dict(row) if row else None
        # Commit any observed proof loss even when the probe itself conflicts.
        raise rejection

    def candidates(self):
        with self.transaction() as connection:
            if connection.execute("SELECT 1 FROM tasks WHERE state IN ('submitted','working','cancel_pending')"
                                  " LIMIT 1").fetchone() is None:
                return []
            self._clock_sample(connection)
            return [dict(row) for row in connection.execute(
                "SELECT * FROM tasks WHERE state IN ('submitted','working','cancel_pending') ORDER BY rowid")]

    def claim(self, task_id, expected_attempt_id, now, *, lost=False, observation_version=None):
        with self.transaction() as connection:
            row = self._task_row(connection, task_id)
            if not row or row['attempt_id'] != expected_attempt_id or row['state'] not in ('submitted', 'working'):
                return None
            sample = self._clock_sample(connection)
            if not self._proof(connection, row, sample):
                return None
            if (row['retry_disposition'] != 'auto_safe' or row['native_started']
                    or (row['state'] == 'submitted' and row['native_ref'] is not None)):
                return None
            effective = sample[1]
            if (row['state'] == 'submitted' and row['attempt'] and
                    effective < min(row['recovery_after'], row['expires_at'])):
                return None
            if row['state'] == 'working' and effective < row['attempt_deadline']:
                if (not lost or effective < row['recovery_after'] or row['attempt'] >= MAX_ATTEMPTS
                        or (observation_version is not None and row['observation_version'] != observation_version)):
                    return None
            failure = None
            if not self._can_run(connection, row):
                failure = 'grant_revoked'
            elif row['attempt'] >= MAX_ATTEMPTS:
                failure = 'attempts_exhausted'
            elif row['expires_at'] <= effective:
                failure = 'deadline_expired'
            if failure is not None:
                connection.execute("""UPDATE tasks SET state='failed',failure=?,retry_disposition='forbidden'
                    WHERE id=?""", (failure, task_id))
                return None
            connection.execute('''UPDATE tasks SET attempt=attempt+1,attempt_id=?,attempt_deadline=?,
                recovery_after=?,native_ref=NULL,native_identity=NULL,native_started=0,observation_version=0,
                dispatch_state='not_started',dispatch_proof=NULL,generation=generation+1,state='working' WHERE id=?''',
                (str(uuid4()), min(effective + ATTEMPT_TIMEOUT, row['expires_at']), effective + RECOVERY_WINDOW, task_id))
            return dict(self._task_row(connection, task_id))

    def authorize_start(self, task_id, attempt_id):
        with self.transaction() as connection:
            row = self._task_row(connection, task_id)
            if (not row or row['attempt_id'] != attempt_id or row['state'] != 'working'
                    or row['native_started'] or row['dispatch_state'] != 'not_started'
                    or row['retry_disposition'] != 'auto_safe'):
                return False
            sample = self._clock_sample(connection)
            if not self._proof(connection, row, sample):
                return False
            if not self._can_run(connection, row):
                failure = 'grant_revoked'
            elif sample[1] >= row['expires_at']:
                failure = 'deadline_expired'
            elif sample[1] >= row['attempt_deadline']:
                return False
            else:
                proof = f'journal:authorize_start:{row["generation"]}'
                connection.execute('''UPDATE tasks SET native_started=1,dispatch_state='dispatch_entered',
                    dispatch_proof=?,retry_disposition='same_attempt_observe' WHERE id=?''', (proof, task_id))
                return True
            connection.execute("""UPDATE tasks SET state='failed',failure=?,retry_disposition='forbidden'
                WHERE id=?""", (failure, task_id))
            return False

    def cancel(self, sender, task_id, *, can_cancel_native=True, correlation=None):
        with self.transaction() as connection:
            row = self._task_row(connection, task_id)
            if not self._authorized_task(connection, sender, row):
                return None
            if correlation is not None and task_correlation(row) != correlation:
                raise RpcError(-32009, 'Correlation mismatch')
            if not self.permitted(connection, sender, row['destination'], 'cancel'):
                raise RpcError(-32050, 'Cancel denied')
            if row['state'] not in ('submitted', 'working'):
                return dict(row)
            if not self._proof(connection, row, self._clock_sample(connection)):
                return dict(self._task_row(connection, task_id))
            if row['state'] == 'working' and row['native_started']:
                if can_cancel_native:
                    state, disposition, failure = 'cancel_pending', 'requested', None
                else:
                    state, disposition, failure = 'canceled', 'unsupported', 'cancel_unsupported'
            else:
                state, disposition, failure = 'canceled', 'confirmed', None
            connection.execute("""UPDATE tasks SET state=?,cancel_disposition=?,failure=?,
                retry_disposition='forbidden' WHERE id=?""", (state, disposition, failure, task_id))
            return dict(self._task_row(connection, task_id))

    def _callback(self, task_id, attempt_id, outcome, native_ref=None, result=None, *,
                  operation_id=None, native_identity=None, payload_digest=None, generation=None,
                  dispatch_proof=None):
        with self.transaction() as connection:
            row = self._task_row(connection, task_id)
            native_identity = native_identity or native_ref
            if (not row or attempt_id is None or row['attempt_id'] != attempt_id or not row['native_started']
                    or (operation_id is not None and row['operation_id'] != operation_id)
                    or (payload_digest is not None and row['digest'] != payload_digest)
                    or (generation is not None and row['generation'] != generation)
                    or (native_ref is not None and row['native_ref'] not in (None, native_ref))
                    or (native_identity is not None and row['native_identity'] not in (None, native_identity))):
                return False
            if row['state'] in ('working', 'cancel_pending'):
                sample = self._clock_sample(connection)
                if self._proof(connection, row, sample):
                    return self._apply_callback(connection, row, outcome, native_ref, native_identity,
                                                result, dispatch_proof, sample[1])
            elif row['state'] == 'canceled':
                return self._record_terminal_callback(connection, row, outcome, native_ref, native_identity,
                                                      result, 'cancel_fence', self.clock())
            elif row['failure'] != 'proof_lost':
                return False
            if native_ref is not None and row['native_ref'] is None:
                connection.execute('UPDATE tasks SET native_ref=?,native_identity=? WHERE id=?',
                                   (native_ref, native_identity, task_id))
            return False

    def _record_terminal_callback(self, connection, row, outcome, native_ref, native_identity, result, reason, now):
        if outcome not in ('completed', 'provider_failed', 'late_result'):
            return False
        self._record_evidence(connection, row['id'], row['operation_id'], row['attempt_id'], native_ref,
                              native_identity, row['digest'], row['generation'], outcome,
                              result, True, reason, now)
        if reason == 'cancel_fence' and result is not None:
            connection.execute('UPDATE tasks SET late_result=?,late_native_ref=? WHERE id=?',
                               (result, native_ref, row['id']))
        return outcome == 'late_result' and reason == 'cancel_fence'

    def _apply_callback(self, connection, row, outcome, native_ref, native_identity, result, dispatch_proof, now):
        task_id = row['id']
        if outcome == 'running' and row['state'] == 'cancel_pending':
            connection.execute('''UPDATE tasks SET native_ref=?,native_identity=?,
                observation_version=observation_version+1 WHERE id=?''', (native_ref, native_identity, task_id))
            return True
        if row['state'] == 'cancel_pending':
            return self._record_terminal_callback(connection, row, outcome, native_ref, native_identity,
                                                  result, 'cancel_fence', now)
        if row['retry_disposition'] == 'manual_reconcile':
            return self._record_terminal_callback(connection, row, outcome, native_ref, native_identity,
                                                  result, 'manual_reconcile', now)
        if outcome == 'running':
            connection.execute('''UPDATE tasks SET native_ref=?,native_identity=?,dispatch_state='accepted',
                observation_version=observation_version+1 WHERE id=?''', (native_ref, native_identity, task_id))
        elif outcome == 'completed':
            connection.execute("""UPDATE tasks SET state='completed',result=?,native_ref=?,native_identity=?,
                dispatch_state='accepted',retry_disposition='forbidden',native_started=0 WHERE id=?""",
                (result, native_ref, native_identity, task_id))
        elif outcome == 'not_started':
            if not dispatch_proof or row['dispatch_state'] != 'dispatch_entered' or row['native_ref'] is not None:
                return False
            connection.execute("""UPDATE tasks SET state='submitted',native_started=0,
                dispatch_state='not_started',dispatch_proof=?,retry_disposition='auto_safe',
                recovery_after=?,attempt_deadline=NULL WHERE id=?""", (dispatch_proof, now, task_id))
        elif outcome == 'deferred' and now < row['attempt_deadline']:
            connection.execute("""UPDATE tasks SET dispatch_state=CASE WHEN dispatch_state='accepted'
                THEN 'accepted' ELSE 'dispatched' END,native_ref=COALESCE(native_ref,?),
                native_identity=COALESCE(native_identity,?) WHERE id=?""", (native_ref, native_identity, task_id))
        elif outcome in ('unknown', 'provider_failed', 'deferred'):
            connection.execute("""UPDATE tasks SET dispatch_state='unknown',dispatch_proof=COALESCE(?,dispatch_proof),
                retry_disposition='manual_reconcile',native_ref=COALESCE(native_ref,?),
                native_identity=COALESCE(native_identity,?) WHERE id=?""",
                (dispatch_proof, native_ref, native_identity, task_id))
        else:
            return False
        return True

    def record_native(self, task_id, attempt_id, native_ref, **kwargs):
        return self._callback(task_id, attempt_id, 'running', native_ref, **kwargs)

    def provider_failed(self, task_id, attempt_id, native_ref, **kwargs):
        return self._callback(task_id, attempt_id, 'provider_failed', native_ref, **kwargs)

    def complete(self, task_id, attempt_id, result, native_ref, **kwargs):
        return self._callback(task_id, attempt_id, 'completed', native_ref, result, **kwargs)

    def record_unknown(self, task_id, attempt_id, *, callback_state='unknown', **kwargs):
        return self._callback(task_id, attempt_id, 'unknown', **kwargs)

    def record_deferred(self, task_id, attempt_id, **kwargs):
        return self._callback(task_id, attempt_id, 'deferred', **kwargs)

    def pre_dispatch_retry(self, task_id, attempt_id, proof, **kwargs):
        return self._callback(task_id, attempt_id, 'not_started', dispatch_proof=proof, **kwargs)

    def record_late_result(self, task_id, attempt_id, result, native_ref, **kwargs):
        return self._callback(task_id, attempt_id, 'late_result', native_ref, result, **kwargs)

    def confirm_cancel(self, task_id, attempt_id):
        return self._finish_cancel(task_id, attempt_id, 'confirmed')

    def cancel_unknown(self, task_id, attempt_id, disposition='unknown'):
        if disposition not in ('unknown', 'unsupported'):
            raise ValueError('Invalid cancellation disposition')
        return self._finish_cancel(task_id, attempt_id, disposition)

    def _finish_cancel(self, task_id, attempt_id, disposition):
        with self.transaction() as connection:
            row = self._task_row(connection, task_id)
            if not row or row['attempt_id'] != attempt_id or row['state'] != 'cancel_pending':
                return False
            if not self._proof(connection, row, self._clock_sample(connection)):
                return False
            failure = None if disposition == 'confirmed' else 'cancel_' + disposition
            connection.execute("""UPDATE tasks SET state='canceled',cancel_disposition=?,failure=?
                WHERE id=?""", (disposition, failure, task_id))
            return True


class ReceiverNode(MyceliumNode):
    def __init__(self, journal, adapter, *, pairing=None):
        if not isinstance(journal, ReceiverJournal):
            raise ValueError('S3e requires its dedicated receiver journal')
        if pairing is None:
            pairing = PairingStore(journal)
        super().__init__(journal, {}, adapter, profile=journal.profile, clock=journal.effective_now, pairing=pairing)

    def rpc(self, peer, method, params):
        if method == 'GroupCheck':
            return self.journal.group_check(peer, params)
        if method == 'ClockSample':
            if not isinstance(params, dict) or params:
                raise RpcError(-32602, 'ClockSample takes no parameters')
            return self.journal.clock_sample(peer)
        if method == 'SendMessage':
            envelope = parse_envelope(params)
            if envelope['destination'] != self.profile:
                raise RpcError(-32602, 'Destination is not hosted here')
            return {'task': self._task(self.journal.accept(peer, envelope))}
        return super().rpc(peer, method, params)


__all__ = ['ReceiverJournal', 'ReceiverNode']
