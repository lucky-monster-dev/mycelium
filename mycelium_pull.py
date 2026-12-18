"""Durable pull/finish state machine for outbound-only desktop delivery."""

import hashlib
import json
import re
from uuid import UUID, uuid4

from mycelium_protocol import EPOCH, MAX_TEXT_BYTES, PROFILE, RpcError, canonical_json, valid_id

PULL_CAPABILITY = 'pull'
STATUS_CAPABILITY = 'status.read'
MAX_PULL_TTL = 300
FINISH_GRACE = 60
TERMINAL_STATES = {'completed', 'failed', 'canceled'}
SCHEMA = '''
CREATE TABLE IF NOT EXISTS pull_operations (
    operation_id TEXT PRIMARY KEY, pairing_id TEXT NOT NULL,
    destination TEXT NOT NULL, receiver_epoch TEXT NOT NULL, text TEXT NOT NULL,
    digest TEXT NOT NULL, expires_at REAL NOT NULL, issue_until REAL NOT NULL,
    finish_until REAL NOT NULL, state TEXT NOT NULL
        CHECK(state IN ('queued','issued','finished','expired','revoked')),
    issued_at REAL, task_id TEXT, terminal_state TEXT, terminal_digest TEXT,
    result TEXT, failure TEXT
)
'''
_PAIR = re.compile(r'^pair:([0-9a-f-]{36})$')
_HEX = re.compile(r'^[0-9a-f]{64}$')


def _pair_id(principal):
    if not isinstance(principal, str) or not _PAIR.fullmatch(principal):
        raise RpcError(-32050, 'Pull pairing authentication required')
    value = principal[5:]
    try:
        if str(UUID(value)) != value:
            raise ValueError
    except ValueError:
        raise RpcError(-32050, 'Pull pairing authentication required') from None
    return value


def _check_text(text):
    if not isinstance(text, str) or not text.strip():
        raise ValueError('Pull text is required')
    if len(text.encode('utf-8')) > MAX_TEXT_BYTES:
        raise ValueError('Pull text is too long')


def _digest(destination, receiver_epoch, text, operation_id, expires_at):
    envelope = {'destination': destination, 'receiver_epoch': receiver_epoch,
                'operation': 'consult', 'text': text, 'operation_id': operation_id, 'expires_at': int(expires_at)}
    return hashlib.sha256(canonical_json(envelope).encode('ascii')).hexdigest()


class PullStore:
    """Store operations in the receiver Journal's SQLite transaction domain."""

    def __init__(self, journal):
        self.journal = journal
        with journal.transaction() as connection:
            connection.execute(SCHEMA)

    def _authorize(self, connection, principal, capability):
        pairing_id = _pair_id(principal)
        row = connection.execute(
            "SELECT state, capabilities FROM pairings WHERE pairing_id=?", (pairing_id,)
        ).fetchone()
        if row is None or row['state'] != 'paired':
            raise RpcError(-32050, 'Pull pairing authentication required')
        try:
            capabilities = json.loads(row['capabilities'])
        except (TypeError, ValueError):
            capabilities = []
        if (capabilities != ['pull', 'status.read'] or not self.journal.permitted(
                connection, principal, self.journal.profile, capability)):
            raise RpcError(-32050, 'Pull capability denied')
        return pairing_id

    @staticmethod
    def _public(row, *, now, issue=False):
        state = row['state']
        if now is not None and (
                state == 'queued' and now > row['issue_until'] or
                state == 'issued' and now > row['finish_until']):
            state = 'expired'
        return {key: row[key] for key in (
            'operation_id', 'pairing_id', 'destination', 'receiver_epoch',
            'digest', 'expires_at', 'issue_until', 'finish_until', 'issued_at',
            'task_id', 'terminal_state', 'result', 'failure'
        )} | {'state': state, 'server_now': now} | ({'text': row['text']} if issue else {})

    def enqueue(self, pairing_id, destination, receiver_epoch, text, now=None, *, ttl=180):
        try:
            pairing_id = str(UUID(pairing_id))
        except (ValueError, TypeError):
            raise ValueError('Invalid pairing ID') from None
        if not PROFILE.fullmatch(destination) or not EPOCH.fullmatch(receiver_epoch):
            raise ValueError('Invalid pull destination or receiver epoch')
        _check_text(text)
        if type(ttl) is not int or not 5 < ttl <= MAX_PULL_TTL:
            raise ValueError('Pull TTL must be between 6 and 300 seconds')
        operation_id = self.journal.epoch + ':' + str(uuid4())
        with self.journal.transaction() as connection:
            now = self.journal.clock() if now is None else now
            expires_at = int(now) + ttl
            digest = _digest(destination, receiver_epoch, text, operation_id, expires_at)
            self._authorize(connection, 'pair:' + pairing_id, PULL_CAPABILITY)
            connection.execute('''INSERT INTO pull_operations
                (operation_id,pairing_id,destination,receiver_epoch,text,digest,
                 expires_at,issue_until,finish_until,state)
                VALUES (?,?,?,?,?,?,?,?,?,'queued')''',
                (operation_id, pairing_id, destination, receiver_epoch, text, digest,
                 expires_at, expires_at - 5, expires_at + FINISH_GRACE))
            return self._public(connection.execute(
                'SELECT * FROM pull_operations WHERE operation_id=?', (operation_id,)).fetchone(), now=now)

    def pull(self, principal, now=None):
        with self.journal.transaction() as connection:
            now = self.journal.clock() if now is None else now
            pairing_id = self._authorize(connection, principal, PULL_CAPABILITY)
            connection.execute(
                "UPDATE pull_operations SET state='expired' "
                "WHERE pairing_id=? AND state='queued' AND issue_until<?",
                (pairing_id, now))
            connection.execute(
                "UPDATE pull_operations SET state='expired' "
                "WHERE pairing_id=? AND state='issued' AND finish_until<?",
                (pairing_id, now))
            # A receipt in its grace period must not block a fresh question.
            row = connection.execute('''SELECT * FROM pull_operations
                WHERE pairing_id=? AND state='issued' AND expires_at>?
                ORDER BY issued_at LIMIT 1''', (pairing_id, now)).fetchone()
            if row is None:
                row = connection.execute('''SELECT * FROM pull_operations
                    WHERE pairing_id=? AND state='queued' AND issue_until>=?
                    ORDER BY rowid LIMIT 1''', (pairing_id, now)).fetchone()
                if row is None:
                    prior = connection.execute('''SELECT * FROM pull_operations
                        WHERE pairing_id=? AND state='issued' AND finish_until>=?
                        ORDER BY issued_at LIMIT 1''', (pairing_id, now)).fetchone()
                    return self._public(prior, now=now, issue=True) if prior else None
                connection.execute(
                    "UPDATE pull_operations SET state='issued',issued_at=? WHERE operation_id=?",
                    (now, row['operation_id']))
                row = connection.execute(
                    "SELECT * FROM pull_operations WHERE operation_id=?",
                    (row['operation_id'],)).fetchone()
            return self._public(row, now=now, issue=True)

    def finish(self, principal, operation_id, task_id, digest, destination,
               receiver_epoch, state, *, result=None, failure=None, now=None):
        if not valid_id(operation_id) or not isinstance(task_id, str):
            raise ValueError('Invalid pull operation or task ID')
        try:
            if str(UUID(task_id)) != task_id:
                raise ValueError
        except ValueError:
            raise ValueError('Invalid pull task ID') from None
        if not _HEX.fullmatch(digest or '') or state not in TERMINAL_STATES:
            raise ValueError('Invalid pull terminal receipt')
        if not PROFILE.fullmatch(destination) or not EPOCH.fullmatch(receiver_epoch):
            raise ValueError('Invalid pull receipt identity')
        if state == 'completed':
            _check_text(result)
            if failure is not None:
                raise ValueError('Successful task cannot have a failure')
        elif result is not None:
            raise ValueError('Unsuccessful task cannot have an answer')
        elif state == 'failed' or failure is not None:
            _check_text(failure)
        payload = {'task_id': task_id, 'digest': digest, 'destination': destination,
                   'receiver_epoch': receiver_epoch, 'state': state,
                   'result': result, 'failure': failure}
        terminal_digest = hashlib.sha256(
            canonical_json(payload).encode('utf-8')).hexdigest()
        with self.journal.transaction() as connection:
            now = self.journal.clock() if now is None else now
            pairing_id = self._authorize(connection, principal, PULL_CAPABILITY)
            row = connection.execute(
                'SELECT * FROM pull_operations WHERE operation_id=? AND pairing_id=?',
                (operation_id, pairing_id)).fetchone()
            if row is None:
                raise RpcError(-32001, 'Pull operation not found')
            if now > row['finish_until']:
                raise RpcError(-32010, 'Pull finish window expired')
            if row['state'] == 'finished':
                if row['terminal_digest'] != terminal_digest:
                    raise RpcError(-32009, 'Pull terminal result conflict')
                return self._public(row, now=now)
            if row['state'] != 'issued':
                raise RpcError(-32010, 'Pull finish window expired')
            if any(row[key] != value for key, value in (
                    ('digest', digest), ('destination', destination),
                    ('receiver_epoch', receiver_epoch))):
                raise RpcError(-32009, 'Pull receipt does not match envelope')
            connection.execute('''UPDATE pull_operations SET state='finished',
                task_id=?,terminal_state=?,terminal_digest=?,result=?,failure=?
                WHERE operation_id=? AND state='issued' ''',
                (task_id, state, terminal_digest, result, failure, operation_id))
            row = connection.execute(
                'SELECT * FROM pull_operations WHERE operation_id=?',
                (operation_id,)).fetchone()
            return self._public(row, now=now)

    def status(self, principal, operation_id, now=None):
        if not valid_id(operation_id):
            raise ValueError('Invalid pull operation ID')
        with self.journal.transaction() as connection:
            now = self.journal.clock() if now is None else now
            pairing_id = self._authorize(connection, principal, STATUS_CAPABILITY)
            row = connection.execute(
                'SELECT * FROM pull_operations WHERE operation_id=? AND pairing_id=?',
                (operation_id, pairing_id)).fetchone()
            if row is None:
                raise RpcError(-32001, 'Pull operation not found')
            return self._public(row, now=now)


    def owner_status(self, operation_id):
        with self.journal.transaction() as connection:
            row = connection.execute('SELECT * FROM pull_operations WHERE operation_id=?',
                                     (operation_id,)).fetchone()
            if row is None:
                raise RpcError(-32001, 'Pull operation not found')
            return self._public(row, now=self.journal.clock())
