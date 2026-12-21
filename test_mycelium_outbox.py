import tempfile
import threading
import unittest
import sqlite3
from pathlib import Path

from mycelium_node import EchoAdapter, MyceliumNode
from mycelium_outbox import Outbox, Route
from mycelium_protocol import RpcError
from mycelium_store import Journal


class Client:
    url = 'http://127.0.0.1:8081/rpc'
    trust_id = 'loopback-http'
    token = 'first-probe-bearer'

    def __init__(self, handler):
        self.handler = handler

    def call(self, method, params):
        return self.handler(method, params)


class OutboxTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.path = Path(scratch.name) / 'outbox.sqlite'
        self.now = 1800000000
        self.profile = 'test/receiver'
        receiver = Journal.initialize(Path(scratch.name) / 'receiver.sqlite', 'receiver', self.profile,
                                      clock=lambda: self.now)
        for capability in ('message', 'consult', 'status.read'):
            receiver.set_grant('alice', self.profile, capability, True)
        self.node = MyceliumNode(receiver, {'alice': 'token'}, EchoAdapter(), profile=self.profile,
                                 clock=lambda: self.now)
        self.calls = []
        self.client = Client(self.handle)
        self.route = Route(self.client, 'test-credential')
        self.outbox = Outbox.initialize(self.path, 'sender', principal='alice', route=self.route,
                                        clock=lambda: self.now)
        self.grants = {capability: self.outbox.grant(self.profile, capability)
                       for capability in ('message', 'consult', 'status.read')}

    def reopen(self, *, generation='sender', principal='alice', route=None):
        return Outbox(self.path, generation, principal=principal, route=route or self.route, clock=lambda: self.now)

    def handle(self, method, params):
        self.calls.append(method)
        return self.node.rpc('alice', method, params)

    def prepare(self, operation='consult', ttl=100, *, approve=True):
        operation_id = self.outbox.prepare(
            self.profile, operation, 'hello', self.now + ttl, receiver_epoch='receiver',
            send_grant=self.grants[operation], read_grant=self.grants['status.read'])['operation_id']
        if approve:
            self.outbox.approve(operation_id, 'operator')
        return operation_id

    def drop_after_commit(self, method, params):
        self.handle(method, params)
        raise TimeoutError('Lost ACK after commit')

    def test_restart_reconciles_invalid_ack_without_user_or_second_send(self):
        operation = self.prepare()
        def malformed(method, params):
            self.handle(method, params)
            return {}
        self.client.handler = malformed
        with self.assertRaises(ValueError):
            self.outbox.send(operation)
        self.assertEqual(self.outbox.get(operation)['state'], 'reconcile')
        self.now += 1
        stop = threading.Event()
        def lookup(method, params):
            stop.set()
            return self.handle(method, params)
        self.client.handler = lookup
        worker = threading.Thread(target=self.reopen().run, args=(stop,))
        worker.start()
        try:
            self.assertTrue(stop.wait(3))
        finally:
            stop.set()
            worker.join(3)
        self.assertEqual(self.calls, ['SendMessage', 'FindReceipt'])
        self.assertEqual(self.outbox.get(operation)['state'], 'accepted')

    def test_loss_before_ack_auto_retries_after_restart_without_second_task(self):
        operation = self.prepare()
        received = threading.Event()
        sent = []
        def drop_once(method, params):
            if method == 'FindReceipt':
                result = self.handle(method, params)
                received.set()
                return result
            result = self.handle(method, params)
            sent.append((params['message']['messageId'], result['task']['id']))
            if len(sent) == 1:
                raise TimeoutError('lost ACK')
            received.set()
            return result
        self.client.handler = drop_once
        with self.assertRaises(TimeoutError):
            self.outbox.send(operation)
        self.now += .5
        restarted = self.reopen()
        stop = threading.Event()
        worker = threading.Thread(target=restarted.run, args=(stop,))
        worker.start()
        try:
            self.assertTrue(received.wait(3))
        finally:
            stop.set()
            worker.join(3)
        accepted = restarted.get(operation)
        self.assertEqual(accepted['state'], 'accepted')
        self.assertEqual(sent, [(operation, accepted['task_id'])])

    def test_explicit_operation_id_reuses_remote_task_from_new_sender_journal(self):
        operation = 'sender:00000000-0000-4000-8000-000000000001'
        first = self.outbox.prepare(self.profile, 'consult', 'hello', self.now + 100, receiver_epoch='receiver',
                                    send_grant=self.grants['consult'], read_grant=self.grants['status.read'],
                                    operation_id=operation)['operation_id']
        self.outbox.approve(first, 'operator')
        first_receipt = self.outbox.send(first)
        second_path = self.path.with_name('second-outbox.sqlite')
        second = Outbox.initialize(second_path, 'sender', principal='alice', route=self.route, clock=lambda: self.now)
        second_grants = {capability: second.grant(self.profile, capability)
                         for capability in ('consult', 'status.read')}
        second_operation = second.prepare(self.profile, 'consult', 'hello', self.now + 100, receiver_epoch='receiver',
                                          send_grant=second_grants['consult'], read_grant=second_grants['status.read'],
                                          operation_id=operation)['operation_id']
        second.approve(second_operation, 'operator')
        second_receipt = second.send(second_operation)
        self.assertEqual(second_receipt['task_id'], first_receipt['task_id'])
        with self.node.journal.transaction() as connection:
            self.assertEqual(connection.execute('SELECT count(*) FROM tasks').fetchone()[0], 1)

    def test_status_reads_without_sending(self):
        operation = self.prepare('message')
        accepted = self.outbox.send(operation)
        row, task = self.outbox.status(operation)
        self.assertEqual(row['task_id'], accepted['task_id'])
        self.assertEqual(task['status']['state'], 'TASK_STATE_COMPLETED')
        self.assertEqual(self.calls, ['SendMessage', 'GetTask'])

    def test_restart_rejects_rebound_identity(self):
        operation = self.prepare()
        self.assertEqual(self.reopen().get(operation)['operation_id'], operation)
        for identity in ({'generation': 'other-generation'}, {'principal': 'other-user'}):
            with self.assertRaises(ValueError):
                self.reopen(**identity)

    def test_expired_operation_never_reaches_transport(self):
        operation = self.prepare(ttl=1)
        self.now += 1
        self.assertEqual(self.outbox.send(operation)['state'], 'expired')
        self.assertFalse(self.calls)

    def test_epoch_mismatch_does_not_replace_receipt(self):
        operation = self.prepare('message')
        def bad_ack(method, params):
            response = self.handle(method, params)
            response['task']['metadata']['mycelium']['receiver_epoch'] = 'another-epoch'
            return response
        self.client.handler = bad_ack
        with self.assertRaisesRegex(ValueError, 'Uncorrelated remote task'):
            self.outbox.send(operation)
        self.client.handler = self.handle
        self.assertEqual(self.outbox.send(operation)['state'], 'accepted')
        self.assertEqual(self.outbox.status(operation)[0]['state'], 'accepted')
        self.assertEqual(self.calls, ['SendMessage', 'FindReceipt', 'GetTask'])

    def test_expired_lost_ack_reconciles_without_resend(self):
        operation = self.prepare('message', 1)
        self.client.handler = self.drop_after_commit
        with self.assertRaises(TimeoutError):
            self.outbox.send(operation)
        self.client.handler = self.handle
        self.now += 2
        self.assertEqual(self.outbox.send(operation)['state'], 'expired')
        row, task = self.outbox.status(operation)
        self.assertEqual(row['task_id'], task['id'])
        self.assertEqual(self.calls, ['SendMessage', 'FindReceipt'])

    def test_stop_and_revoke_block_send_but_not_separate_read(self):
        revoked = self.prepare()
        stopped = self.prepare()
        self.client.handler = self.drop_after_commit
        for operation in (revoked, stopped):
            with self.assertRaises(TimeoutError):
                self.outbox.send(operation)
        self.outbox.stop(stopped)
        self.outbox.revoke(self.grants['consult'])
        self.now += 1
        self.client.handler = self.handle
        restarted = self.reopen()
        self.assertEqual(restarted.send(revoked)['state'], 'revoked')
        self.assertEqual(restarted.send(stopped)['stopped'], 1)
        for operation in (revoked, stopped):
            self.assertIn(restarted.status(operation)[0]['state'], ('revoked', 'prepared', 'reconcile'))
        self.assertEqual(self.calls, ['SendMessage', 'SendMessage', 'FindReceipt', 'FindReceipt'])
        self.outbox.revoke(self.grants['status.read'])
        with self.assertRaises(RpcError):
            restarted.status(revoked)

    def test_route_change_rejected_before_io(self):
        operation = self.prepare()
        alternate = Client(self.handle)
        alternate.url = 'http://127.0.0.1:8082/rpc'
        moved = self.reopen(route=Route(alternate, 'test-credential'))
        with self.assertRaises(RpcError):
            moved.send(operation)
        self.assertFalse(self.calls)
        self.assertEqual(self.outbox.send(operation)['state'], 'accepted')

    def test_confirmed_remote_denial_is_terminal_and_not_reconciled_forever(self):
        operation = self.prepare()
        self.node.journal.set_grant('alice', self.profile, 'consult', False)
        with self.assertRaises(RpcError):
            self.outbox.send(operation)
        self.assertEqual(self.outbox.get(operation)['state'], 'denied')
        self.now += 100
        self.reopen().send(operation)
        self.assertEqual(self.outbox.get(operation)['state'], 'denied')
        self.assertEqual(self.calls, ['SendMessage'])

    def test_retry_denial_after_lost_ack_recovers_receipt_when_read_restored(self):
        operation = self.prepare('message', ttl=3)
        committed = []

        def drop_ack(method, params):
            if method == 'FindReceipt':
                return self.handle(method, params)
            committed.append(self.handle(method, params)['task']['id'])
            raise TimeoutError('Lost ACK after commit')

        self.client.handler = drop_ack
        with self.assertRaises(TimeoutError):
            self.outbox.send(operation)

        self.node.journal.set_grant('alice', self.profile, 'status.read', False)
        self.client.handler = self.handle
        self.now += 1
        restarted = self.reopen()
        self.assertEqual(restarted.send(operation)['state'], 'reconcile')
        self.assertEqual(self.calls, ['SendMessage', 'FindReceipt'])

        self.now += 3
        self.outbox.revoke(self.grants['message'])
        self.node.journal.set_grant('alice', self.profile, 'message', False)
        self.node.journal.set_grant('alice', self.profile, 'status.read', True)
        recovered = self.reopen().send(operation)
        self.assertEqual(recovered['state'], 'expired')
        reconciled, task = self.reopen().status(operation)
        self.assertEqual(reconciled['state'], 'expired')
        self.assertEqual(reconciled['task_id'], committed[0])
        self.assertEqual(reconciled['send_attempts'], 1)
        self.assertEqual(task['id'], committed[0])
        self.assertEqual(self.calls, ['SendMessage', 'FindReceipt', 'FindReceipt'])

    def test_old_generation_cannot_be_submitted_even_with_new_grants(self):
        with self.assertRaises(ValueError):
            self.outbox.prepare(self.profile, 'consult', 'old', self.now + 100, receiver_epoch='receiver',
                                send_grant=self.grants['consult'], read_grant=self.grants['status.read'],
                                operation_id='old:00000000-0000-4000-8000-000000000001')

    def test_change_of_bearer_under_same_route_reference_blocks_retry(self):
        operation = self.prepare()
        self.client.handler = self.drop_after_commit
        with self.assertRaises(TimeoutError):
            self.outbox.send(operation)
        alternate = Client(self.handle)
        alternate.token = 'second-probe-bearer'
        moved = self.reopen(route=Route(alternate, self.route.credential_id))
        self.now += 1
        with self.assertRaises(RpcError):
            moved.send(operation)
        self.assertEqual(self.calls, ['SendMessage'])

    def test_fresh_send_uses_one_native_dispatch(self):
        operation = self.prepare()
        self.assertEqual(self.outbox.send(operation)['state'], 'accepted')
        self.assertEqual(self.calls, ['SendMessage'])

    def test_expired_sending_lease_reconciles_after_restart(self):
        operation = self.prepare()
        claimed = self.outbox._claim(operation)
        self.assertEqual(claimed['state'], 'sending')
        self.now += 31
        restarted = self.reopen()
        row = restarted.get(operation)
        self.assertEqual(row['state'], 'reconcile')
        self.assertEqual(row['send_attempts'], 1)
        self.assertEqual(restarted.send(operation)['state'], 'reconcile')
        self.assertEqual(self.calls, ['FindReceipt'])

    def test_v2_queued_attempt_is_migrated_to_reconcile(self):
        operation = self.prepare()
        connection = sqlite3.connect(self.path)
        try:
            connection.execute("UPDATE outbox SET state='queued', send_attempts=1 WHERE operation_id=?", (operation,))
            connection.execute('PRAGMA user_version=2')
            connection.commit()
        finally:
            connection.close()
        migrated = self.reopen()
        self.assertEqual(migrated.get(operation)['state'], 'reconcile')
        self.assertEqual(migrated.get(operation)['send_attempts'], 1)

    def test_tampered_payload_is_denied_before_transport(self):
        operation = self.prepare()
        connection = sqlite3.connect(self.path)
        try:
            connection.execute("UPDATE outbox SET text='tampered' WHERE operation_id=?", (operation,))
            connection.commit()
        finally:
            connection.close()
        self.outbox.send(operation)
        self.assertEqual(self.outbox.get(operation)['state'], 'denied')
        self.assertFalse(self.calls)

    def test_preview_and_approval_digest_cas(self):
        operation = self.prepare(approve=False)
        preview = self.outbox.preview(operation)
        self.assertEqual(preview['url'], self.route.client.url)
        self.assertEqual(preview['digest'], self.outbox.get(operation)['digest'])
        self.assertEqual(preview['capability_scope'], ['consult', 'status.read'])
        with self.assertRaises(RpcError):
            self.outbox.approve(operation, 'operator', expected_digest='0' * 64)
        approved = self.outbox.approve(operation, 'operator', expected_digest=preview['digest'])
        self.assertEqual(approved['approval_digest'], preview['digest'])

    def test_late_nonterminal_status_does_not_replace_terminal_receipt(self):
        operation = self.prepare('message')
        self.outbox.send(operation)
        original = self.handle

        def late_status(method, params):
            task = original(method, params)
            if method == 'GetTask':
                task['status']['state'] = 'TASK_STATE_WORKING'
            return task

        self.client.handler = late_status
        row, task = self.outbox.status(operation)
        self.assertEqual(row['state'], 'accepted')
        self.assertEqual(row['remote_state'], 'TASK_STATE_COMPLETED')
        self.assertIsNone(task)

    def test_missing_database_is_not_created(self):
        missing = self.path.with_name('missing.sqlite')
        with self.assertRaises(Exception):
            Outbox(missing, 'sender', principal='alice', route=self.route, clock=lambda: self.now)
        self.assertFalse(missing.exists())


if __name__ == '__main__':
    unittest.main()
