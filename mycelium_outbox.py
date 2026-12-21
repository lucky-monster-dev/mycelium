import hashlib
import hmac
import json
import secrets
import sqlite3
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID, uuid4

from mycelium_protocol import RpcError, canonical_json, parse_envelope


OUTBOX_SCHEMA = '''
CREATE TABLE identity (generation TEXT NOT NULL, principal TEXT NOT NULL, binding_salt BLOB NOT NULL);
CREATE TABLE grants (id TEXT PRIMARY KEY, destination TEXT NOT NULL, capability TEXT NOT NULL,
    binding TEXT NOT NULL);
CREATE TABLE outbox (
    operation_id TEXT PRIMARY KEY, destination TEXT NOT NULL, receiver_epoch TEXT NOT NULL, operation TEXT NOT NULL,
    text TEXT NOT NULL, expires_at INTEGER NOT NULL, digest TEXT NOT NULL,
    state TEXT NOT NULL, task_id TEXT, remote_state TEXT, send_attempts INTEGER NOT NULL DEFAULT 0,
    lease_until REAL, last_error TEXT, send_grant TEXT NOT NULL, read_grant TEXT NOT NULL,
    binding TEXT NOT NULL, stopped INTEGER NOT NULL DEFAULT 0, retry_after REAL NOT NULL DEFAULT 0,
    approval_state TEXT NOT NULL DEFAULT 'prepared', approval_actor TEXT, approval_digest TEXT,
    approval_expires REAL
);
'''
LEASE_SECONDS = 30
SCHEMA_VERSION = 3
TERMINAL_REMOTE_STATES = frozenset(('TASK_STATE_COMPLETED', 'TASK_STATE_FAILED', 'TASK_STATE_CANCELED'))
REMOTE_STATES = TERMINAL_REMOTE_STATES | {'TASK_STATE_SUBMITTED', 'TASK_STATE_WORKING'}


@dataclass(frozen=True)
class Route:
    client: object
    credential_id: str

    def binding(self, salt):
        proof = hmac.new(salt, self.client.token.encode('ascii'), hashlib.sha256).hexdigest()
        return canonical_json([self.client.url, self.client.trust_id, self.credential_id, proof])


class Outbox:
    def __init__(self, path, generation, *, principal, route, clock=None):
        self.path = Path(path).resolve()
        self.generation = generation
        if not principal or not route.credential_id:
            raise ValueError('Principal and credential reference are required')
        self.principal, self.route = principal, route
        self.clock = clock or time.time
        self._migrate()
        with self.transaction() as connection:
            self.salt = connection.execute('SELECT binding_salt FROM identity').fetchone()[0]
            self._recover_sending(connection, self.clock())

    @classmethod
    def initialize(cls, path, generation, *, principal, route, clock=None):
        path = Path(path)
        with path.open('xb'):
            pass
        connection = sqlite3.connect(path)
        try:
            connection.executescript('BEGIN IMMEDIATE;\n' + OUTBOX_SCHEMA)
            connection.execute(f'PRAGMA user_version={SCHEMA_VERSION}')
            connection.execute('INSERT INTO identity VALUES (?,?,?)', (generation, principal, secrets.token_bytes(32)))
            connection.commit()
        finally:
            connection.close()
        return cls(path, generation, principal=principal, route=route, clock=clock)

    def _check_identity(self, connection):
        if [tuple(row) for row in connection.execute('SELECT generation,principal FROM identity')] != [(self.generation, self.principal)]:
            raise ValueError('Outbox generation does not match local identity')

    def _migrate(self):
        connection = sqlite3.connect(self.path.as_uri() + '?mode=rw', uri=True)
        try:
            connection.execute('BEGIN IMMEDIATE')
            version = connection.execute('PRAGMA user_version').fetchone()[0]
            if version not in (2, SCHEMA_VERSION):
                raise ValueError('Unsupported outbox format; preserve it for reconciliation')
            self._check_identity(connection)
            if version == SCHEMA_VERSION:
                connection.commit()
                return
            columns = {row[1] for row in connection.execute('PRAGMA table_info(outbox)')}
            additions = {
                'approval_state': "TEXT NOT NULL DEFAULT 'prepared'",
                'approval_actor': 'TEXT',
                'approval_digest': 'TEXT',
                'approval_expires': 'REAL',
            }
            for name, definition in additions.items():
                if name not in columns:
                    connection.execute(f'ALTER TABLE outbox ADD COLUMN {name} {definition}')
            connection.execute("UPDATE outbox SET state='reconcile', lease_until=NULL, retry_after=0 "
                               "WHERE state='sending' OR (state='queued' AND send_attempts>0)")
            connection.execute("UPDATE outbox SET state='prepared', approval_state='prepared' "
                               "WHERE state='queued' AND send_attempts=0")
            connection.execute("UPDATE outbox SET approval_state='consumed' "
                               "WHERE state IN ('sending', 'accepted', 'reconcile')")
            connection.execute("UPDATE outbox SET approval_state='rejected' "
                               "WHERE state IN ('denied', 'revoked')")
            connection.execute("UPDATE outbox SET approval_state='expired' "
                               "WHERE state='expired'")
            connection.execute(f'PRAGMA user_version={SCHEMA_VERSION}')
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    @contextmanager
    def transaction(self):
        connection = sqlite3.connect(self.path.as_uri() + '?mode=rw', uri=True)
        connection.row_factory = sqlite3.Row
        try:
            connection.execute('BEGIN IMMEDIATE')
            if connection.execute('PRAGMA user_version').fetchone()[0] != SCHEMA_VERSION:
                raise ValueError('Unsupported outbox format; preserve it for reconciliation')
            self._check_identity(connection)
            yield connection
            connection.commit()
        finally:
            connection.close()

    def grant(self, destination, capability):
        if capability not in ('consult', 'message', 'status.read'):
            raise ValueError('Unknown local capability')
        grant_id = str(uuid4())
        with self.transaction() as connection:
            connection.execute('INSERT INTO grants VALUES (?,?,?,?)',
                               (grant_id, destination, capability, self.route.binding(self.salt)))
        return grant_id

    def revoke(self, grant_id):
        with self.transaction() as connection:
            connection.execute('DELETE FROM grants WHERE id=?', (grant_id,))

    @staticmethod
    def permitted(connection, grant_id, destination, capability, binding):
        return connection.execute('SELECT 1 FROM grants WHERE id=? AND destination=? AND capability=? AND binding=?',
                                  (grant_id, destination, capability, binding)).fetchone() is not None

    def prepare(self, destination, operation, text, expires_at, *, receiver_epoch, send_grant, read_grant, operation_id=None):
        if operation_id is None:
            operation_id = f'{self.generation}:{uuid4()}'
        if not isinstance(operation_id, str) or operation_id.partition(':')[0] != self.generation:
            raise ValueError('Invalid operation_id')
        envelope = dict(destination=destination, receiver_epoch=receiver_epoch, operation=operation,
                        text=text, expires_at=expires_at, operation_id=operation_id)
        digest = parse_envelope(self.params(envelope))['digest']
        with self.transaction() as connection:
            binding = self.route.binding(self.salt)
            if not (self.permitted(connection, send_grant, destination, operation, binding)
                    and self.permitted(connection, read_grant, destination, 'status.read', binding)):
                raise RpcError(-32050, 'Local route not authorized')
            connection.execute('''INSERT INTO outbox
                (operation_id,destination,receiver_epoch,operation,text,expires_at,digest,state,send_grant,read_grant,
                 binding,approval_state)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?)''',
                (operation_id, destination, receiver_epoch, operation, text, expires_at, digest, 'prepared',
                 send_grant, read_grant, binding, 'prepared'))
            return dict(connection.execute('SELECT * FROM outbox WHERE operation_id=?', (operation_id,)).fetchone())

    def get(self, operation_id):
        with self.transaction() as connection:
            row = connection.execute('SELECT * FROM outbox WHERE operation_id=?', (operation_id,)).fetchone()
            return dict(row) if row else None

    def preview(self, operation_id):
        with self.transaction() as connection:
            row = connection.execute('''SELECT operation_id,destination,receiver_epoch,operation,text,expires_at,digest,
                                               state,approval_state,approval_actor,approval_expires,binding
                                        FROM outbox WHERE operation_id=?''', (operation_id,)).fetchone()
            if row is None:
                return None
            result = dict(row)
            self._check_digest(result)
            result['url'] = json.loads(result.pop('binding'))[0]
            result['capability_scope'] = [result.pop('operation'), 'status.read']
            return result

    def _check_digest(self, row, expected_digest=None):
        if (row['operation_id'].partition(':')[0] != self.generation
                or parse_envelope(self.params(row))['digest'] != row['digest']
                or (expected_digest is not None and expected_digest != row['digest'])):
            raise RpcError(-32050, 'Outbox payload differs from the approved preview')

    def approve(self, operation_id, actor, *, expected_digest=None):
        if not isinstance(actor, str) or not actor.strip():
            raise ValueError('Approval actor is required')
        actor = actor.strip()
        with self.transaction() as connection:
            row = connection.execute('SELECT * FROM outbox WHERE operation_id=?', (operation_id,)).fetchone()
            if row is None:
                return None
            row = dict(row)
            self._check_digest(row, expected_digest)
            if row['binding'] != self.route.binding(self.salt):
                raise RpcError(-32009, 'Outbox route changed; no approval was recorded')
            if row['approval_state'] in ('approved', 'consumed'):
                if row['approval_actor'] != actor or row['approval_digest'] != row['digest']:
                    raise RpcError(-32050, 'Operation was approved by another actor or payload changed')
                return row
            now = self.clock()
            if row['stopped'] or row['approval_state'] != 'prepared' or row['state'] != 'prepared':
                return row
            if now >= row['expires_at']:
                connection.execute("UPDATE outbox SET state='expired', approval_state='expired' "
                                   "WHERE operation_id=? AND state='prepared' AND approval_state='prepared'",
                                   (operation_id,))
                return dict(connection.execute('SELECT * FROM outbox WHERE operation_id=?', (operation_id,)).fetchone())
            updated = connection.execute('''UPDATE outbox SET approval_state='approved', approval_actor=?,
                    approval_digest=?, approval_expires=?
                WHERE operation_id=? AND state='prepared' AND approval_state='prepared'
                  AND digest=?''',
                (actor, row['digest'], row['expires_at'], operation_id, row['digest']))
            if updated.rowcount != 1:
                return dict(connection.execute('SELECT * FROM outbox WHERE operation_id=?', (operation_id,)).fetchone())
            return dict(connection.execute('SELECT * FROM outbox WHERE operation_id=?', (operation_id,)).fetchone())

    def reject(self, operation_id, actor=None):
        if actor is not None and (not isinstance(actor, str) or not actor.strip()):
            raise ValueError('Rejection actor is required')
        actor = actor.strip() if isinstance(actor, str) else None
        with self.transaction() as connection:
            row = connection.execute('SELECT * FROM outbox WHERE operation_id=?', (operation_id,)).fetchone()
            if row is None:
                return None
            row = dict(row)
            if row['approval_state'] == 'rejected':
                return row
            if row['approval_state'] != 'prepared' or row['state'] != 'prepared':
                return row
            connection.execute('''UPDATE outbox SET state='denied', approval_state='rejected', approval_actor=?
                WHERE operation_id=? AND state='prepared' AND approval_state='prepared' ''', (actor, operation_id))
            return dict(connection.execute('SELECT * FROM outbox WHERE operation_id=?', (operation_id,)).fetchone())

    def stop(self, operation_id):
        with self.transaction() as connection:
            connection.execute('UPDATE outbox SET stopped=1 WHERE operation_id=?', (operation_id,))

    @staticmethod
    def _recover_sending(connection, now, operation_id=None):
        connection.execute('''UPDATE outbox SET state='reconcile', lease_until=NULL, retry_after=0, last_error=?
            WHERE state='sending' AND (lease_until IS NULL OR lease_until<=?)
              AND (? IS NULL OR operation_id=?)''', ('lease_expired', now, operation_id, operation_id))

    def _claim(self, operation_id):
        with self.transaction() as connection:
            row = connection.execute('SELECT * FROM outbox WHERE operation_id=?', (operation_id,)).fetchone()
            if row is None or row['stopped'] or row['state'] != 'prepared' or row['send_attempts']:
                return None
            now = self.clock()
            if row['approval_state'] != 'approved':
                return None
            try:
                self._check_digest(row, row['approval_digest'])
                if (row['approval_digest'] is None or not row['approval_actor']
                        or row['approval_expires'] != row['expires_at']):
                    raise ValueError('Approval is incomplete')
            except (ValueError, RpcError):
                connection.execute("UPDATE outbox SET state='denied', approval_state='rejected', last_error=? "
                                   "WHERE operation_id=? AND state='prepared'", ('invalid_approval', operation_id))
                return None
            if row['binding'] != self.route.binding(self.salt):
                raise RpcError(-32009, 'Outbox route changed; no Send was issued')
            if now >= row['expires_at']:
                connection.execute("UPDATE outbox SET state='expired', approval_state='expired' WHERE operation_id=?",
                                   (operation_id,))
                return None
            if not (self.permitted(connection, row['send_grant'], row['destination'], row['operation'], row['binding'])
                    and self.permitted(connection, row['read_grant'], row['destination'], 'status.read', row['binding'])):
                connection.execute("UPDATE outbox SET state='revoked', lease_until=NULL WHERE operation_id=?",
                                   (operation_id,))
                return None
            if now < row['retry_after']:
                return None
            updated = connection.execute('''UPDATE outbox SET state='sending', approval_state='consumed',
                send_attempts=send_attempts+1, lease_until=?, last_error=NULL WHERE operation_id=?
                AND state='prepared' AND approval_state='approved' AND approval_digest=digest AND send_attempts=0''',
                (now + LEASE_SECONDS, operation_id))
            if updated.rowcount != 1:
                return None
            return dict(connection.execute('SELECT * FROM outbox WHERE operation_id=?', (operation_id,)).fetchone())

    @staticmethod
    def _validate_task(row, task):
        metadata = task.get('metadata') if isinstance(task, dict) else None
        mesh = metadata.get('mycelium') if isinstance(metadata, dict) else None
        task_id = task.get('id') if isinstance(task, dict) else None
        status = task.get('status') if isinstance(task, dict) else None
        try:
            if (not isinstance(task_id, str) or str(UUID(task_id)) != task_id or not isinstance(mesh, dict)
                    or (row['task_id'] is not None and task_id != row['task_id'])
                    or any(mesh.get(key) != row[key] for key in ('operation_id','digest','destination','receiver_epoch'))
                    or not isinstance(status, dict)
                    or not isinstance(status.get('state'), str)):
                raise ValueError
        except ValueError:
            raise ValueError('Uncorrelated remote task acknowledgement') from None
        return task_id, status['state']

    def _record_ack(self, row, task):
        task_id, status = self._validate_task(row, task)
        with self.transaction() as connection:
            connection.execute('''UPDATE outbox SET state='accepted', task_id=?, remote_state=?, lease_until=NULL
                WHERE operation_id=? AND state='sending' AND send_attempts=?''',
                (task_id, status, row['operation_id'], row['send_attempts']))
            return dict(connection.execute('SELECT * FROM outbox WHERE operation_id=?', (row['operation_id'],)).fetchone())

    def _record_failure(self, operation_id, attempt, error):
        state = 'reconcile'
        if isinstance(error, RpcError):
            if error.code == -32050:
                state = 'denied' if attempt == 1 else 'reconcile'
            elif error.code in (-32009, -32602, -32601, -32600):
                state = 'denied'
            elif error.code == -32010:
                state = 'reconcile'
        with self.transaction() as connection:
            connection.execute('''UPDATE outbox SET state=?, lease_until=NULL, last_error=?, retry_after=?
                WHERE operation_id=? AND state='sending' AND send_attempts=?''',
                (state, type(error).__name__, self.clock() + min(8, .25 * 2**min(attempt-1, 5)), operation_id, attempt))

    @staticmethod
    def params(row):
        return {
            'message': {'messageId': row['operation_id'], 'role': 'ROLE_USER',
                        'parts': [{'text': row['text']}],
                        'metadata': {'mycelium': {'destination': row['destination'],
                                                  'receiver_epoch': row['receiver_epoch'],
                                                  'operation': row['operation'], 'expires_at': row['expires_at']}}},
            'configuration': {'returnImmediately': True},
        }

    def send(self, operation_id):
        existing = self.get(operation_id)
        if existing is not None and existing['state'] == 'reconcile':
            if existing['stopped']:
                return existing
            now = self.clock()
            if now >= existing['expires_at']:
                with self.transaction() as connection:
                    connection.execute("UPDATE outbox SET state='expired', lease_until=NULL "
                                       "WHERE operation_id=? AND state='reconcile'", (operation_id,))
                    return dict(connection.execute('SELECT * FROM outbox WHERE operation_id=?',
                                                   (operation_id,)).fetchone())
            with self.transaction() as connection:
                if not self.permitted(connection, existing['send_grant'], existing['destination'],
                                      existing['operation'], existing['binding']):
                    connection.execute("UPDATE outbox SET state='revoked', lease_until=NULL "
                                       "WHERE operation_id=? AND state='reconcile'", (operation_id,))
                    return dict(connection.execute('SELECT * FROM outbox WHERE operation_id=?',
                                                   (operation_id,)).fetchone())
            self.status(operation_id)
            return self.get(operation_id)
        if existing is not None and existing['state'] in ('accepted', 'denied', 'expired', 'revoked'):
            return existing
        row = self._claim(operation_id)
        if row is None:
            current = self.get(operation_id)
            if current is not None and current['state'] == 'prepared' and current['approval_state'] != 'approved':
                return dict(current, state='denied', denial='approval_required')
            return current
        try:
            # Re-read every local gate after the durable claim. Stop, revoke,
            # expiry, and route drift must win over a stale pre-claim snapshot.
            with self.transaction() as connection:
                current = dict(connection.execute('SELECT * FROM outbox WHERE operation_id=?',
                                                  (operation_id,)).fetchone())
                now = self.clock()
                if (current['state'] != 'sending' or current['send_attempts'] != row['send_attempts']
                        or current['stopped']):
                    return current
                if now >= current['expires_at'] or (current['approval_expires'] is not None
                                                    and now >= current['approval_expires']):
                    connection.execute("UPDATE outbox SET state='expired', lease_until=NULL WHERE operation_id=?",
                                       (operation_id,))
                    return dict(connection.execute('SELECT * FROM outbox WHERE operation_id=?',
                                                   (operation_id,)).fetchone())
                if (current['binding'] != self.route.binding(self.salt)
                        or not self.permitted(connection, current['send_grant'], current['destination'],
                                              current['operation'], current['binding'])):
                    connection.execute("UPDATE outbox SET state='revoked', lease_until=NULL WHERE operation_id=?",
                                       (operation_id,))
                    return dict(connection.execute('SELECT * FROM outbox WHERE operation_id=?',
                                                   (operation_id,)).fetchone())
            response = self.route.client.call('SendMessage', self.params(row))
            return self._record_ack(row, response.get('task') if isinstance(response, dict) else None)
        except (OSError, ValueError) as error:
            self._record_failure(operation_id, row['send_attempts'], error)
            raise

    def status(self, operation_id):
        with self.transaction() as connection:
            found = connection.execute('SELECT * FROM outbox WHERE operation_id=?', (operation_id,)).fetchone()
            if found is None:
                return None, None
            row = dict(found)
            if not row['send_attempts']:
                return row, None
            if row['binding'] != self.route.binding(self.salt) or not self.permitted(
                    connection, row['read_grant'], row['destination'], 'status.read', row['binding']):
                raise RpcError(-32050, 'Read-only reconciliation is not authorized on this route')
        try:
            task = (self.route.client.call('GetTask', {'id': row['task_id']}) if row['task_id'] else
                    self.route.client.call('FindReceipt', {'operation_id': operation_id,
                                                           'receiver_epoch': row['receiver_epoch']}))
        except RpcError as error:
            if error.code == -32001 and not row['task_id']:
                return row, None
            raise
        task_id, state = self._validate_task(row, task)
        with self.transaction() as connection:
            current_row = connection.execute('SELECT * FROM outbox WHERE operation_id=?',
                                             (operation_id,)).fetchone()
            current = dict(current_row)
            if (current['state'] == 'accepted'
                    and current['remote_state'] in TERMINAL_REMOTE_STATES
                    and current['remote_state'] != state):
                current['lease_until'] = None
                return current, None
            can_promote = (
                current['state'] not in ('expired', 'revoked', 'denied')
                and not current['stopped']
                and self.clock() < current['expires_at']
                and self.permitted(connection, current['send_grant'], current['destination'],
                                   current['operation'], current['binding'])
            )
            next_state = 'accepted' if can_promote else current['state']
            connection.execute('''UPDATE outbox SET state=?, task_id=?, remote_state=?, lease_until=NULL
                WHERE operation_id=? AND (task_id IS NULL OR task_id=?)''',
                (next_state, task_id, state, operation_id, task_id))
            current = dict(connection.execute('SELECT * FROM outbox WHERE operation_id=?', (operation_id,)).fetchone())
        if current['task_id'] != task_id:
            raise ValueError('Uncorrelated remote task status')
        return current, task if current['remote_state'] == state else None

    def run(self, stop_event, interval=.1):
        while not stop_event.is_set():
            with self.transaction() as connection:
                now = self.clock()
                due = list(connection.execute('''SELECT operation_id, state FROM outbox
                    WHERE binding=? AND stopped=0 AND retry_after<=?
                    AND (state='reconcile' OR (state='prepared' AND approval_state='approved')) ORDER BY rowid''',
                    (self.route.binding(self.salt), now)))
            for operation_id, state in due:
                if stop_event.is_set():
                    break
                try:
                    if state == 'reconcile':
                        with self.transaction() as connection:
                            reserved = connection.execute("""UPDATE outbox SET retry_after=?
                                WHERE operation_id=? AND state='reconcile' AND stopped=0 AND retry_after<=?""",
                                (self.clock() + 5, operation_id, now)).rowcount
                        if reserved:
                            self.status(operation_id)
                    else:
                        self.send(operation_id)
                except (OSError, ValueError):
                    continue
            stop_event.wait(interval)
