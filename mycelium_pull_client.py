"""Outbound-only desktop worker. Local tasks own execution and recovery."""
import math
import time

from mycelium_protocol import RpcError, valid_id, parse_envelope
from mycelium_outbox import Outbox
from mycelium_pull import _digest, FINISH_GRACE, MAX_PULL_TTL


class PullClient:
    def __init__(self, node, rpc, pairing_id, server_epoch, endpoint):
        self.node, self.rpc = node, rpc
        self.journal = node.journal
        self.pairing_id = pairing_id
        self.sender = 'reverse:' + pairing_id
        self.server_epoch = server_epoch
        with self.journal.transaction() as db:
            db.execute('''CREATE TABLE IF NOT EXISTS pull_binding (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1), pairing TEXT,
                server_epoch TEXT, endpoint TEXT)''')
            binding = (pairing_id, server_epoch, endpoint)
            db.execute('INSERT OR IGNORE INTO pull_binding VALUES (1,?,?,?)', binding)
            if tuple(db.execute('SELECT pairing,server_epoch,endpoint FROM pull_binding').fetchone()) != binding:
                raise ValueError('Different pull pairing or local gateway')
            db.execute('''CREATE TABLE IF NOT EXISTS deliveries (
                operation_id TEXT PRIMARY KEY, digest TEXT NOT NULL, deadline INTEGER NOT NULL,
                expiry INTEGER NOT NULL, ack TEXT)''')
            for cap in ('consult', 'status.read'):
                db.execute('INSERT OR IGNORE INTO grants VALUES (?,?,?)',
                           (self.sender, node.profile, cap))

    def _accept(self, env, elapsed):
        if not isinstance(env, dict):
            raise ValueError('Expected a pull envelope')
        op = env.get('operation_id')
        expiry, now = env.get('expires_at'), env.get('server_now')
        issued = env.get('issued_at')
        if (not valid_id(op) or op.partition(':')[0] != self.server_epoch
                or env.get('pairing_id') != self.pairing_id or env.get('state') != 'issued'
                or env.get('destination') != self.node.profile
                or env.get('receiver_epoch') != self.journal.epoch
                or type(expiry) not in (int, float) or not 0 < expiry < 2**53 or int(expiry) != expiry
                or type(now) not in (int, float) or not -FINISH_GRACE <= expiry - now <= MAX_PULL_TTL
                or type(issued) not in (int, float) or not expiry - MAX_PULL_TTL <= issued <= min(now, expiry - 5)
                or env.get('issue_until') != expiry - 5 or env.get('finish_until') != expiry + FINISH_GRACE
                or not isinstance(env.get('text'), str)):
            raise ValueError('Unexpected pull identity or time window')
        expiry = int(expiry)
        digest = _digest(self.node.profile, self.journal.epoch, env['text'], op, expiry)
        if env.get('digest') != digest:
            raise ValueError('Pull digest mismatch')
        deadline = math.floor(self.journal.clock() + (expiry - now) - elapsed)
        # Grace is for reporting a known task, never for starting expired work.
        if deadline <= self.journal.clock():
            return
        data = dict(operation_id=op, destination=self.node.profile, receiver_epoch=self.journal.epoch,
                    operation='consult', text=env['text'], expires_at=deadline)
        parse_envelope(Outbox.params(data))
        with self.journal.transaction() as db:
            db.execute('INSERT OR IGNORE INTO deliveries VALUES (?,?,?,?,NULL)', (op, digest, deadline, expiry))
            row = db.execute('SELECT * FROM deliveries WHERE operation_id=?', (op,)).fetchone()
            if row['digest'] != digest:
                raise ValueError('Pull payload changed')
            data['expires_at'] = row['deadline']
        if data['expires_at'] <= self.journal.clock():
            return
        try:
            self.journal.accept(self.sender, parse_envelope(Outbox.params(data)), self.journal.clock())
        except RpcError as exc:
            if exc.code != -32602 or self.journal.clock() < data['expires_at']:
                raise

    def _pending(self):
        with self.journal.transaction() as db:
            return [dict(row, receiver_epoch=self.journal.epoch) for row in db.execute("""
                SELECT t.operation_id,t.id AS task_id,t.destination,t.state,t.result,t.failure,
                       d.digest
                FROM tasks t JOIN deliveries d ON d.operation_id=t.operation_id
                WHERE t.sender=? AND d.ack IS NULL AND t.state IN ('completed','failed','canceled')
                ORDER BY t.rowid""", (self.sender,))]

    def _check(self, row, reply):
        if (not isinstance(reply, dict) or reply.get('pairing_id') != self.pairing_id
                or reply.get('receiver_epoch') != row['receiver_epoch']
                or any(reply.get(k) != row[k] for k in ('operation_id','digest','destination'))):
            raise ValueError('Unrelated pull receipt')
        if reply.get('state') == 'finished' and (
                reply.get('terminal_state') != row['state']
                or any(reply.get(k) != row[k] for k in ('task_id','result','failure'))):
            raise ValueError('Pull terminal result conflict')

    def _report(self, row, recover):
        op = row['operation_id']
        status = self.rpc.call('PullStatus', {'operation_id': op}) if recover else None
        if recover:
            self._check(row, status)
        if not recover or status['state'] == 'issued':
            status = self.rpc.call('Finish', row)
            self._check(row, status)
        if status.get('state') not in ('finished', 'expired'):
            raise ValueError('Missing terminal receipt')
        with self.journal.transaction() as db:
            db.execute('UPDATE deliveries SET ack=? WHERE operation_id=? AND digest=?',
                       (status['state'], op, row['digest']))
        return status

    def poll_once(self):
        for row in self._pending():
            return self._report(row, True)
        started = time.monotonic()
        env = self.rpc.call('Pull', {})
        if env is not None:
            self._accept(env, time.monotonic() - started)
        self.node.dispatch_once()
        for row in self._pending():
            return self._report(row, False)
        return None
