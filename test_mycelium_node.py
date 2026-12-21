import http.client
import base64
import hashlib
import json
import tempfile
import sqlite3
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from mycelium_node import EchoAdapter, MyceliumNode, Observation, make_server
from mycelium_hermes import HermesAdapter
from mycelium_protocol import RpcError
from mycelium_store import ATTEMPT_TIMEOUT, RECOVERY_WINDOW, Journal
from mycelium_mailbox import MailboxStore
from mycelium_pairing import PairingStore
from mycelium_mailbox_worker import MailboxDeliveryWorker
from mycelium_mailbox_v2 import MailboxRouteV2Relay


class Adapter:
    def __init__(self):
        self.started = []
        self.status = {}
        self.cancelable = set()

    def start(self, task):
        attempt = task['attempt_id']
        self.started.append(attempt)
        observation = self.status.get(attempt, Observation('unknown'))
        if observation.state == 'unknown':
            raise TimeoutError('No native acknowledgement')
        return observation

    def observe(self, task):
        return self.status.get(task['attempt_id'], Observation('missing'))

    def cancel(self, task):
        return task['attempt_id'] in self.cancelable


class NodeTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / 'node.sqlite'
        self.profile = 'test/receiver'
        self.journal = Journal.initialize(self.path, 'receiver', self.profile, clock=lambda: self.now)
        self.now = 1800000000
        self.adapter = Adapter()
        self.node = self.open_node()
        for capability in ('message', 'consult', 'status.read', 'cancel'):
            self.journal.set_grant('alice', self.profile, capability, True)

    def open_node(self):
        return MyceliumNode(Journal(self.path, 'receiver', self.profile, clock=lambda: self.now),
                            {'alice': 'test-token', 'bob': 'other-token'},
                            self.adapter, profile=self.profile, clock=lambda: self.now)

    def params(self, operation='consult'):
        return {'message': {'messageId': f'alice-epoch:{uuid4()}', 'role': 'ROLE_USER',
                            'parts': [{'text': 'synthetic input'}],
                            'metadata': {'mycelium': {'operation': operation, 'destination': self.profile,
                                                      'receiver_epoch': 'receiver', 'expires_at': self.now + 180}}},
                'configuration': {'returnImmediately': True}}

    def send(self, params=None):
        return self.node.rpc('alice', 'SendMessage', params or self.params())['task']['id']

    def get(self, task_id):
        return self.node.rpc('alice', 'GetTask', {'id': task_id})

    def test_duplicates_conflict_and_separate_read_grant(self):
        params = self.params()
        task_id = self.send(params)
        self.journal.set_grant('alice', self.profile, 'consult', False)
        self.assertEqual(self.send(params), task_id)
        with self.assertRaises(RpcError):
            self.send()
        params['message']['parts'][0]['text'] = 'another payload'
        with self.assertRaises(RpcError) as error:
            self.send(params)
        self.assertEqual(error.exception.code, -32009)
        with self.assertRaises(RpcError):
            self.node.rpc('bob', 'GetTask', {'id': task_id})
        self.journal.set_grant('alice', self.profile, 'status.read', False)
        with self.assertRaises(RpcError):
            self.get(task_id)
        with self.assertRaises(RpcError):
            self.send(params)

    def test_mailbox_rpc_uses_authenticated_principal_and_base64_transport(self):
        path = self.path.with_name('mailbox.sqlite')
        journal = Journal.initialize(path, 'relay-epoch', 'relay/hermes', clock=lambda: self.now)
        pairs = PairingStore.install(journal)
        mailbox = MailboxStore.install(journal)
        def pair(label):
            invite = pairs.create_invite('https://relay.example.test/v1/mycelium/pair', 'sha256:' + 'ab' * 32,
                                         ['consult', 'status.read'])
            verifier = hashlib.sha256(('token-' + label).encode()).hexdigest()
            return pairs.accept(invite.public(), invite.secret, label, verifier=verifier,
                                requested_capabilities=['consult', 'status.read'])
        sender = pair('sender')
        recipient = pair('recipient')
        binding = mailbox.bind_route(sender['pairing_id'], sender['principal'],
                                     recipient['pairing_id'], recipient['principal'])
        node = MyceliumNode(journal, {}, EchoAdapter(), profile=journal.profile,
                            pairing=pairs, mailbox_store=mailbox, clock=lambda: self.now)
        expires = self.now + 30
        operation = 'sender:' + str(uuid4())
        put = node.rpc(sender['principal'], 'MailboxPut', {
            'recipient': recipient['principal'], 'operation_id': operation,
            'ciphertext': base64.b64encode(b'opaque').decode('ascii'),
            'expires_at': expires, 'envelope_version': 'v1'})
        self.assertEqual(put['binding_id'], binding)
        envelope = node.rpc(recipient['principal'], 'MailboxPoll', {'sender': sender['principal']})
        self.assertEqual(envelope['ciphertext'], base64.b64encode(b'opaque').decode('ascii'))
        ack = node.rpc(recipient['principal'], 'MailboxAck', {
            'sender': sender['principal'], 'operation_id': operation,
            'delivery_receipt': envelope['delivery_receipt'], 'mailbox_id': envelope['mailbox_id'],
            'envelope_digest': envelope['envelope_digest']})
        self.assertEqual(ack['status'], 'acked')
        with self.assertRaises(RpcError):
            node.rpc(sender['principal'], 'MailboxPoll', {'sender': sender['principal']})

    def test_mailbox_rpc_rejects_bad_base64_and_disabled_store(self):
        with self.assertRaises(RpcError) as error:
            self.node.rpc('alice', 'MailboxPut', {})
        self.assertEqual(error.exception.code, -32601)

    def test_mailbox_worker_replays_inbox_without_native_dispatch(self):
        path = self.path.with_name('worker-mailbox.sqlite')
        journal = Journal.initialize(path, 'relay-epoch', 'relay/hermes', clock=lambda: self.now)
        pairs = PairingStore.install(journal)
        mailbox = MailboxStore.install(journal)
        def pair(label):
            invite = pairs.create_invite('https://relay.example.test/v1/mycelium/pair',
                                         'sha256:' + 'ab' * 32, ['consult', 'status.read'])
            verifier = hashlib.sha256(('worker-token-' + label).encode()).hexdigest()
            return pairs.accept(invite.public(), invite.secret, label, verifier=verifier,
                                requested_capabilities=['consult', 'status.read'])
        sender = pair('worker-sender')
        recipient = pair('worker-recipient')
        mailbox.bind_route(sender['pairing_id'], sender['principal'],
                           recipient['pairing_id'], recipient['principal'])
        node = MyceliumNode(journal, {}, EchoAdapter(), profile=journal.profile,
                            pairing=pairs, mailbox_store=mailbox, clock=lambda: self.now)
        operation = 'sender:' + str(uuid4())
        node.rpc(sender['principal'], 'MailboxPut', {
            'recipient': recipient['principal'], 'operation_id': operation,
            'ciphertext': base64.b64encode(b'worker-opaque').decode('ascii'),
            'expires_at': self.now + 30, 'envelope_version': 'v1'})
        class Rpc:
            def __init__(self):
                self.calls = []
            def call(self, method, params):
                self.calls.append((method, params))
                return node.rpc(recipient['principal'], method, params)
        rpc = Rpc()
        worker = MailboxDeliveryWorker(journal, rpc, 'relay:worker')
        first = worker.poll_once(sender['principal'])
        self.assertEqual(first['envelope']['ciphertext'], b'worker-opaque')
        self.assertEqual(first['ack']['status'], 'acked')
        self.assertIsNone(worker.poll_once(sender['principal']))
        self.assertEqual([method for method, _ in rpc.calls], ['MailboxPoll', 'MailboxAck', 'MailboxPoll'])
        with journal.transaction() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM tasks').fetchone()[0], 0)

    def test_mailbox_worker_retries_a_lost_ack_without_duplicate_inbox_row(self):
        path = self.path.with_name('worker-retry.sqlite')
        journal = Journal.initialize(path, 'relay-epoch', 'relay/hermes', clock=lambda: self.now)
        pairs = PairingStore.install(journal)
        mailbox = MailboxStore.install(journal)
        def pair(label):
            invite = pairs.create_invite('https://relay.example.test/v1/mycelium/pair',
                                         'sha256:' + 'cd' * 32, ['consult', 'status.read'])
            verifier = hashlib.sha256(('retry-token-' + label).encode()).hexdigest()
            return pairs.accept(invite.public(), invite.secret, label, verifier=verifier,
                                requested_capabilities=['consult', 'status.read'])
        sender = pair('retry-sender')
        recipient = pair('retry-recipient')
        mailbox.bind_route(sender['pairing_id'], sender['principal'],
                           recipient['pairing_id'], recipient['principal'])
        node = MyceliumNode(journal, {}, EchoAdapter(), profile=journal.profile,
                            pairing=pairs, mailbox_store=mailbox, clock=lambda: self.now)
        node.rpc(sender['principal'], 'MailboxPut', {
            'recipient': recipient['principal'], 'operation_id': 'sender:' + str(uuid4()),
            'ciphertext': base64.b64encode(b'retry-opaque').decode('ascii'),
            'expires_at': self.now + 30, 'envelope_version': 'v1'})
        class Rpc:
            def __init__(self):
                self.ack_attempts = 0
            def call(self, method, params):
                if method == 'MailboxAck' and self.ack_attempts == 0:
                    self.ack_attempts += 1
                    raise OSError('lost ACK')
                if method == 'MailboxAck':
                    self.ack_attempts += 1
                return node.rpc(recipient['principal'], method, params)
        worker = MailboxDeliveryWorker(journal, Rpc(), 'relay:retry')
        with self.assertRaises(OSError):
            worker.poll_once(sender['principal'])
        second = worker.poll_once(sender['principal'])
        self.assertEqual(second['ack']['status'], 'acked')
        with journal.transaction() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM mailbox_inbox').fetchone()[0], 1)

    def test_mailbox_v2_rpc_uses_binding_and_separate_route_methods(self):
        path = self.path.with_name('rpc-v2.sqlite')
        journal = Journal.initialize(path, 'relay-epoch', 'relay/vps', clock=lambda: self.now)
        pairs = PairingStore.install(journal)
        def pair(label):
            caps = ['mailbox.write' if label.endswith('sender') else 'mailbox.read', 'status.read']
            invite = pairs.create_invite('https://relay.example.test/v1/mycelium/pair',
                                         'sha256:' + 'ef' * 32, caps)
            verifier = hashlib.sha256(('v2-token-' + label).encode()).hexdigest()
            return pairs.accept(invite.public(), invite.secret, label, verifier=verifier,
                                requested_capabilities=caps)
        sender = pair('rpc-v2-sender')
        recipient = pair('rpc-v2-recipient')
        relay = MailboxRouteV2Relay.install(journal)
        descriptor = relay.create_route(sender['principal'], recipient['principal'], 'mailbox:recipient',
                                        'recipient/hermes', 'recipient-epoch')
        node = MyceliumNode(journal, {}, None, relay_only=True, profile=journal.profile,
                            pairing=pairs, mailbox_v2_relay=relay, clock=lambda: self.now)
        operation = 'sender:' + str(uuid4())
        put = node.rpc(sender['principal'], 'MailboxPutV2', {
            'binding_id': descriptor['binding_id'], 'operation_id': operation,
            'ciphertext': base64.b64encode(b'v2-rpc').decode('ascii'),
            'expires_at': self.now + 30, 'envelope_version': 'v1'})
        envelope = node.rpc(recipient['principal'], 'MailboxPollV2', {'binding_id': descriptor['binding_id']})
        ack = node.rpc(recipient['principal'], 'MailboxAckV2', {
            'binding_id': descriptor['binding_id'], 'mailbox_id': envelope['mailbox_id'],
            'operation_id': operation, 'delivery_receipt': envelope['delivery_receipt'],
            'envelope_digest': envelope['envelope_digest']})
        self.assertEqual(put['mailbox_id'], envelope['mailbox_id'])
        self.assertEqual(envelope['ciphertext'], base64.b64encode(b'v2-rpc').decode('ascii'))
        self.assertEqual(ack['status'], 'acked')

    def test_message_is_inert_and_consult_revocation_prevents_dispatch(self):
        message = self.send(self.params('message'))
        consultation = self.send()
        self.journal.set_grant('alice', self.profile, 'consult', False)
        self.assertEqual(self.node.dispatch_once(), 0)
        self.assertEqual(self.get(message)['status']['state'], 'TASK_STATE_COMPLETED')
        self.assertEqual(self.get(consultation)['metadata']['mycelium']['failure'], 'grant_revoked')
        self.assertEqual(self.adapter.started, [])

    def test_restart_after_claim_and_late_result_fencing(self):
        task_id = self.send()
        first = self.journal.claim(task_id, None, self.now)
        self.node = self.open_node()
        self.assertEqual(self.node.dispatch_once(), 0)
        self.now += RECOVERY_WINDOW
        self.assertEqual(self.node.dispatch_once(), 1)
        second = self.journal.lookup('alice', task_id)
        self.assertEqual(self.adapter.started, [second['attempt_id']])
        self.assertNotEqual(first['attempt_id'], second['attempt_id'])
        self.assertFalse(self.journal.complete(task_id, first['attempt_id'], 'obsolete', 'first'))
        self.node = self.open_node()
        self.now += ATTEMPT_TIMEOUT - 1
        self.assertEqual(self.node.dispatch_once(), 0)
        self.assertEqual(self.get(task_id)['status']['state'], 'TASK_STATE_WORKING')
        self.adapter.status[second['attempt_id']] = Observation('completed', 'second', 'recovered')
        self.assertEqual(self.node.dispatch_once(), 0)
        self.assertEqual(self.get(task_id)['artifacts'][0]['parts'][0]['text'], 'recovered')
        self.assertFalse(self.journal.complete(task_id, second['attempt_id'], 'second delivery', 'second'))

    def test_journal_profile_and_task_id_are_bound_before_dispatch(self):
        with self.assertRaises(ValueError):
            MyceliumNode(Journal(self.path, 'receiver', 'test/other', clock=lambda: self.now),
                         {'alice': 'test-token'}, self.adapter, profile=self.profile,
                         clock=lambda: self.now)
        with self.assertRaises(RpcError) as error:
            self.node.rpc('alice', 'GetTask', {'id': 'é' * 36})
        self.assertEqual(error.exception.code, -32602)

    def test_lost_native_ack_recovers_by_observing_original_attempt(self):
        task_id = self.send()
        self.assertEqual(self.node.dispatch_once(), 1)
        original, = self.adapter.started
        self.adapter.status[original] = Observation('running', 'original-turn')
        self.now += RECOVERY_WINDOW + 1
        self.node = self.open_node()
        self.assertEqual(self.node.dispatch_once(), 0)
        self.adapter.status[original] = Observation('completed', 'original-turn', 'original answer')
        self.node.dispatch_once()
        self.assertEqual(self.adapter.started, [original])
        self.assertEqual(self.get(task_id)['artifacts'][0]['parts'], [{'text': 'original answer'}])

    def test_lost_native_ack_restarts_once_and_keeps_budget_after_restart(self):
        task_id = self.send()
        self.node.dispatch_once()
        self.now += RECOVERY_WINDOW
        self.node = self.open_node()
        self.assertEqual(self.node.dispatch_once(), 0)
        self.assertEqual(len(set(self.adapter.started)), 1)
        self.assertEqual(self.get(task_id)['metadata']['mycelium']['retry_disposition'], 'manual_reconcile')
        independent = self.send(self.params('message'))
        self.assertEqual(self.get(independent)['status']['state'], 'TASK_STATE_COMPLETED')

    def test_unobservable_text_consult_restarts_once_under_original_receipt(self):
        params = self.params()
        task = self.send(params)
        self.node.dispatch_once()
        first, = self.adapter.started
        self.adapter.status[first] = Observation('unknown')
        self.now += RECOVERY_WINDOW
        self.node = self.open_node()
        self.assertEqual(self.node.dispatch_once(), 0)
        self.assertEqual(self.adapter.started, [first])
        self.assertFalse(self.journal.complete(task, first, 'late', 'old'))
        self.assertEqual(self.send(params), task)
        self.assertNotIn('artifacts', self.get(task))
        self.assertEqual(self.node.dispatch_once(), 0)

    def test_provider_retry_preserves_receipt_and_fences_old_result_after_restart(self):
        params = self.params()
        task_id = self.send(params)
        self.node.dispatch_once()
        old, = self.adapter.started
        self.adapter.status[old] = Observation('provider_failed', 'native-error')
        self.node.dispatch_once()
        self.assertNotIn('artifacts', self.get(task_id))
        self.node = self.open_node()
        self.assertEqual(self.node.dispatch_once(), 0)
        self.assertEqual(self.send(params), task_id)
        self.assertFalse(self.journal.complete(task_id, old, 'stale', 'native-error'))
        self.assertFalse(self.journal.provider_failed(task_id, old, 'native-error'))
        self.assertEqual(self.get(task_id)['metadata']['mycelium']['retry_disposition'], 'manual_reconcile')
        self.assertNotIn('artifacts', self.get(task_id))
        self.assertEqual(self.send(params), task_id)

    def test_two_terminal_provider_notices_exhaust_only_the_current_consultation(self):
        task_id = self.send()
        with patch.object(self.adapter, 'start', return_value=Observation('provider_failed', 'err')) as start:
            self.node.dispatch_once()
            self.now += RECOVERY_WINDOW
            self.node = self.open_node()
            self.node.dispatch_once()
            self.node.dispatch_once()
            self.assertEqual(start.call_count, 1)
        result = self.get(task_id)
        self.assertNotIn('artifacts', result)
        self.assertEqual(result['metadata']['mycelium']['retry_disposition'], 'manual_reconcile')
        self.assertEqual(self.get(self.send(self.params('message')))['status']['state'], 'TASK_STATE_COMPLETED')

    def test_revoke_or_cancel_between_provider_attempts_blocks_restart(self):
        first, second = self.send(), self.send()
        with patch.object(self.adapter, 'start', return_value=Observation('provider_failed', 'err')):
            self.assertEqual(self.node.dispatch_once(), 2)
        self.node.rpc('alice', 'CancelTask', {'id': first})
        self.journal.set_grant('alice', self.profile, 'consult', False)
        self.now += RECOVERY_WINDOW
        self.assertEqual(self.open_node().dispatch_once(), 0)
        self.assertEqual(self.get(first)['status']['state'], 'TASK_STATE_CANCELED')
        self.assertEqual(self.get(second)['metadata']['mycelium']['retry_disposition'], 'manual_reconcile')

    def test_receipt_reconciliation_obeys_owner_read_grant_and_epoch(self):
        params = self.params()
        task_id = self.send(params)
        request = {'operation_id': params['message']['messageId'], 'receiver_epoch': 'receiver'}
        self.assertEqual(self.node.rpc('alice', 'FindReceipt', request)['id'], task_id)
        self.journal.set_grant('bob', self.profile, 'status.read', True)
        with self.assertRaises(RpcError) as missing:
            self.node.rpc('bob', 'FindReceipt', request)
        self.assertEqual(missing.exception.code, -32001)
        with self.assertRaises(RpcError) as epoch:
            self.node.rpc('alice', 'FindReceipt', {**request, 'receiver_epoch': 'other'})
        self.assertEqual(epoch.exception.code, -32009)
        self.journal.set_grant('alice', self.profile, 'status.read', False)
        with self.assertRaises(RpcError):
            self.node.rpc('alice', 'FindReceipt', request)

    def test_consult_probe_http_and_revocation(self):
        from mycelium_protocol import probe_consult
        from mycelium_transport import RpcClient

        params = self.params()
        op = params['message']['messageId']
        with make_server(self.node) as server:
            thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': .02})
            thread.start()
            try:
                url = f'http://127.0.0.1:{server.server_port}/rpc'
                client = RpcClient(url, 'test-token')
                def check():
                    return probe_consult(client.call, op, 'receiver', self.profile)
                self.assertIsNone(check())
                self.journal.set_grant('alice', self.profile, 'consult', False)
                for action in (check, lambda: client.call('SendMessage', params)):
                    with self.assertRaises(RpcError) as denied:
                        action()
                    self.assertEqual(denied.exception.code, -32050)
                self.journal.set_grant('alice', self.profile, 'consult', True)
                task = client.call('SendMessage', params)['task']
                self.journal.set_grant('alice', self.profile, 'consult', False)
                self.assertEqual(check()['id'], task['id'])
                for cap in ('status.read', 'consult'):
                    self.journal.set_grant('bob', self.profile, cap, True)
                self.assertIsNone(probe_consult(RpcClient(url, 'other-token').call, op, 'receiver', self.profile))
                self.journal.set_grant('alice', self.profile, 'status.read', False)
                with self.assertRaises(RpcError) as denied:
                    check()
                self.assertEqual(denied.exception.code, -32050)
            finally:
                server.shutdown()
                thread.join()

    def test_consult_probe_distinguishes_existing_letter(self):
        params = self.params('message')
        tid = self.send(params)
        req = dict(operation_id=params['message']['messageId'], receiver_epoch='receiver')
        with self.assertRaises(RpcError) as conflict:
            self.node.rpc('alice', 'FindReceipt', dict(req, mode='consult-v1'))
        self.assertEqual(conflict.exception.code, -32009)
        self.assertEqual(self.node.rpc('alice', 'FindReceipt', req)['id'], tid)

    def test_probe_rejects_mismatches_and_legacy_errors(self):
        from mycelium_protocol import probe_consult
        op = self.params()['message']['messageId']
        for change in (dict(missing=1), dict(extra=True), dict(receiver_epoch='old'),
                       dict(operation_id='other'), dict(mode='other'), dict(destination='other/profile')):
            with self.assertRaises(ValueError):
                probe_consult(lambda _, p: dict(p, missing=True, destination=self.profile) | change,
                              op, 'receiver', self.profile)
        def legacy(*args):
            raise RpcError(-32001, 'Task not found')
        with self.assertRaises(RpcError):
            probe_consult(legacy, op, 'receiver', self.profile)
        with self.assertRaises(RpcError):
            self.node.rpc('alice', 'FindReceipt', dict(operation_id=op, receiver_epoch='receiver', mode=None))

    def test_concurrent_recovery_workers_do_not_spend_same_slot(self):
        task_id = self.send()
        first = self.journal.claim(task_id, None, self.now)
        self.now += RECOVERY_WINDOW
        peers = [self.open_node(), self.open_node()]
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(MyceliumNode.dispatch_once, peers))
        self.assertEqual(sum(results), 1)
        self.assertEqual(len(self.adapter.started), 1)
        self.assertIsNone(self.journal.claim(task_id, first['attempt_id'], self.now, lost=True))

    def test_stale_missing_cannot_replace_a_freshly_observed_live_turn(self):
        task_id = self.send()
        first = self.journal.claim(task_id, None, self.now)
        self.now += RECOVERY_WINDOW
        def late_missing(row):
            self.assertTrue(self.journal.record_native(row['id'], row['attempt_id'], 'live-turn'))
            return Observation('missing')
        self.node._bounded_observe = late_missing
        self.assertEqual(self.node.dispatch_once(), 0)
        result = self.get(task_id)['metadata']['mycelium']
        self.assertEqual(result['attempt_id'], first['attempt_id'])
        self.assertEqual(result['attempt'], 1)

    def test_native_authorization_is_one_shot_and_rechecks_revocation(self):
        first_id = self.send()
        other_id = self.send()
        first = self.journal.claim(first_id, None, self.now)
        other = self.journal.claim(other_id, None, self.now)
        self.assertTrue(self.journal.authorize_start(first_id, first['attempt_id']))
        self.assertFalse(self.journal.authorize_start(first_id, first['attempt_id']))
        self.journal.set_grant('alice', self.profile, 'consult', False)
        self.assertFalse(self.journal.authorize_start(other_id, other['attempt_id']))
        self.assertEqual(self.get(other_id)['metadata']['mycelium']['failure'], 'grant_revoked')

    def test_second_worker_does_not_replace_an_inflight_native_start(self):
        task_id = self.send()
        entered, release = threading.Event(), threading.Event()
        attempts = []
        def healthy_start(row):
            attempts.append(row['attempt_id'])
            entered.set()
            self.assertTrue(release.wait(3))
            return Observation('completed', 'live-turn', 'original result')
        self.adapter.start = healthy_start
        with ThreadPoolExecutor(max_workers=1) as pool:
            running = pool.submit(self.node.dispatch_once)
            try:
                self.assertTrue(entered.wait(3))
                self.now += RECOVERY_WINDOW + 1
                self.assertEqual(self.open_node().dispatch_once(), 0)
            finally:
                release.set()
            self.assertEqual(running.result(timeout=3), 1)
        self.assertEqual(len(attempts), 1)
        self.assertEqual(self.get(task_id)['artifacts'][0]['parts'], [{'text': 'original result'}])

    def test_stop_at_reservation_is_terminal_without_native_cancel(self):
        self.adapter = EchoAdapter()
        self.node = self.open_node()
        task_id = self.send()
        claim = self.journal.claim(task_id, None, self.now)
        stopped = self.node.rpc('alice', 'CancelTask', {'id': task_id})
        self.assertEqual(stopped['status']['state'], 'TASK_STATE_CANCELED')
        self.assertFalse(self.journal.authorize_start(task_id, claim['attempt_id']))

    def test_local_poll_delay_does_not_spend_retry_before_native_deadline(self):
        task_id = self.send()
        self.node.dispatch_once()
        self.adapter.observe = lambda _: Observation('deferred')
        self.now += RECOVERY_WINDOW + 1
        self.assertEqual(self.node.dispatch_once(), 0)
        self.assertEqual(self.get(task_id)['metadata']['mycelium']['attempt'], 1)
        self.now += ATTEMPT_TIMEOUT
        self.assertEqual(self.node.dispatch_once(), 0)
        self.assertEqual(self.get(task_id)['metadata']['mycelium']['attempt'], 1)
        self.assertEqual(self.get(task_id)['metadata']['mycelium']['retry_disposition'], 'manual_reconcile')

    def test_hermes_replacement_does_not_block_next_ready_result_in_same_scan(self):
        first_id = self.send()
        second_id = self.send()
        first = self.journal.claim(first_id, None, self.now)
        second = self.journal.claim(second_id, None, self.now)
        elapsed = 0
        self.adapter = HermesAdapter('http://127.0.0.1:8081/rpc', 'fixture-token', clock=lambda: elapsed)
        self.node = self.open_node()
        terminal = {'id': 'task-0123456789abcdef', 'contextId': self.adapter.context(second),
                    'status': {'state': 'TASK_STATE_COMPLETED'}, 'artifacts': [{'parts': [{'text': 'answer'}]}]}
        self.adapter._poll_seen[first['attempt_id']] = elapsed
        self.adapter._next_poll_at = self.adapter.poll_interval
        def native_rpc(method, params):
            nonlocal elapsed
            if method == 'SendMessage':
                elapsed += 2
                return {}
            self.assertEqual(params['contextId'], self.adapter.context(second))
            return {'tasks': [terminal]}
        self.now += ATTEMPT_TIMEOUT + 1
        with patch.object(self.adapter.client, 'call', side_effect=native_rpc):
            self.assertEqual(self.node.dispatch_once(), 0)
        result = self.get(second_id)
        self.assertEqual(result['metadata']['mycelium']['attempt'], 1)
        self.assertNotIn('artifacts', result)

    def test_stop_after_claim_prevents_recovery_until_cancel_observed(self):
        task_id = self.send()
        def running_start(task):
            self.adapter.started.append(task['attempt_id'])
            return Observation('running', 'native')
        self.adapter.start = running_start
        self.node.dispatch_once()
        attempt_id, = self.adapter.started
        self.node.rpc('alice', 'CancelTask', {'id': task_id})
        self.now += ATTEMPT_TIMEOUT
        self.assertEqual(self.node.dispatch_once(), 0)
        self.assertEqual(self.get(task_id)['metadata']['mycelium']['state'], 'canceled')
        self.assertEqual(self.get(task_id)['metadata']['mycelium']['cancel_disposition'], 'unsupported')
        self.assertFalse(self.journal.complete(task_id, attempt_id, 'late but observed', 'native'))
        self.assertEqual(self.get(task_id)['status']['state'], 'TASK_STATE_CANCELED')
        self.assertNotIn('late_result', self.get(task_id)['metadata']['mycelium'])
        self.assertEqual(self.journal.lookup('alice', task_id)['late_result'], 'late but observed')

    def test_completed_observation_during_cancel_pending_is_kept_as_late_result(self):
        task_id = self.send()
        self.adapter.start = lambda task: Observation('running', 'native')
        self.node.dispatch_once()
        self.adapter.cancelable.clear()
        self.adapter.observe = lambda task: Observation('completed', 'native', 'late answer')
        self.node.rpc('alice', 'CancelTask', {'id': task_id})
        self.assertEqual(self.node.dispatch_once(), 0)
        row = self.journal.lookup('alice', task_id)
        self.assertEqual(row['state'], 'canceled')
        self.assertEqual(row['late_result'], 'late answer')

    def test_callback_without_attempt_id_is_rejected(self):
        task_id = self.send()
        self.adapter.start = lambda task: Observation('running', 'native')
        self.node.dispatch_once()
        with self.journal.transaction() as db:
            row = dict(db.execute('SELECT * FROM tasks WHERE id=?', (task_id,)).fetchone())
        self.assertFalse(self.journal.complete(
            task_id, None, 'forged', 'native', operation_id=row['operation_id'],
            native_identity='native', payload_digest=row['digest'], generation=row['generation']))
        self.assertNotIn('artifacts', self.get(task_id))

    def test_initial_receipt_survives_dispatch(self):
        task = self.node.rpc('alice', 'SendMessage', self.params())['task']
        params = {'id': task['id'], 'correlation': task['metadata']['mycelium']['correlation']}
        self.adapter.start = lambda task: Observation('running', 'native')
        self.assertEqual(self.node.dispatch_once(), 1)
        current = self.node.rpc('alice', 'GetTask', params)
        self.assertEqual(current['metadata']['mycelium']['correlation'], params['correlation'])
        canceled = self.node.rpc('alice', 'CancelTask', params)
        self.assertEqual(canceled['metadata']['mycelium']['state'], 'cancel_pending')

    def test_cancel_with_stale_correlation_leaves_task_untouched(self):
        task_id = self.send()
        key = self.get(task_id)['metadata']['mycelium']['correlation']
        for invalid in (None, 'stale'):
            with self.assertRaisesRegex(RpcError, 'Correlation mismatch'):
                self.node.rpc('alice', 'CancelTask', {'id': task_id, 'correlation': invalid})
        self.assertEqual(self.journal.lookup('alice', task_id)['state'], 'submitted')
        canceled = self.node.rpc('alice', 'CancelTask', {'id': task_id, 'correlation': key})
        self.assertEqual(canceled['status']['state'], 'TASK_STATE_CANCELED')

    def test_cancel_before_claim_fences_native_start(self):
        task_id = self.send()
        canceled = self.node.rpc('alice', 'CancelTask', {'id': task_id})
        self.assertEqual(canceled['status']['state'], 'TASK_STATE_CANCELED')
        self.assertEqual(self.node.dispatch_once(), 0)
        self.assertEqual(self.adapter.started, [])

    def test_stale_callback_tuple_is_evidence_only(self):
        task_id = self.send()
        self.adapter.start = lambda task: Observation('running', 'native')
        self.node.dispatch_once()
        with self.journal.transaction() as db:
            row = dict(db.execute('SELECT * FROM tasks WHERE id=?', (task_id,)).fetchone())
        self.assertFalse(self.journal.complete(
            task_id, row['attempt_id'], 'stale', 'native', operation_id=row['operation_id'],
            native_identity='native', payload_digest=row['digest'], generation=row['generation'] + 1))
        self.assertNotIn('artifacts', self.get(task_id))
        with self.journal.transaction() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM callback_evidence WHERE task_id=?',
                                        (task_id,)).fetchone()[0], 1)
        self.assertTrue(self.journal.complete(
            task_id, row['attempt_id'], 'answer', 'native', operation_id=row['operation_id'],
            native_identity='native', payload_digest=row['digest'], generation=row['generation']))
        self.assertEqual(self.get(task_id)['artifacts'][0]['parts'], [{'text': 'answer'}])

    def test_safe_pre_dispatch_failure_is_the_only_auto_retry(self):
        calls = []
        def start(task):
            calls.append(task['attempt_id'])
            if len(calls) == 1:
                return Observation('not_started', dispatch_proof='adapter:no_io',
                                   retry_disposition='auto_safe')
            return Observation('completed', 'native-ok', 'answer')
        self.adapter.start = start
        task_id = self.send()
        self.assertEqual(self.node.dispatch_once(), 1)
        with self.journal.transaction() as db:
            row = dict(db.execute('SELECT * FROM tasks WHERE id=?', (task_id,)).fetchone())
        self.assertEqual(row['state'], 'submitted')
        self.assertEqual(row['retry_disposition'], 'auto_safe')
        self.assertEqual(self.node.dispatch_once(), 1)
        self.assertEqual(self.get(task_id)['artifacts'][0]['parts'], [{'text': 'answer'}])

    def test_v2_inflight_migration_is_manual_reconcile(self):
        path = self.path.with_name('legacy.sqlite')
        connection = sqlite3.connect(path)
        connection.executescript('''
            CREATE TABLE identity (epoch TEXT NOT NULL, profile TEXT NOT NULL);
            CREATE TABLE grants (
                sender TEXT NOT NULL, destination TEXT NOT NULL, capability TEXT NOT NULL,
                PRIMARY KEY (sender, destination, capability));
            CREATE TABLE tasks (
                id TEXT PRIMARY KEY, sender TEXT NOT NULL, destination TEXT NOT NULL,
                operation_id TEXT NOT NULL, digest TEXT NOT NULL, operation TEXT NOT NULL,
                text TEXT NOT NULL, expires_at INTEGER NOT NULL, state TEXT NOT NULL,
                attempt INTEGER NOT NULL DEFAULT 0, attempt_id TEXT, attempt_deadline REAL,
                recovery_after REAL, native_ref TEXT, native_started INTEGER NOT NULL DEFAULT 0,
                observation_version INTEGER NOT NULL DEFAULT 0, result TEXT, failure TEXT,
                UNIQUE(sender, destination, operation_id));
            INSERT INTO identity VALUES ('receiver', 'test/receiver');
            INSERT INTO tasks VALUES ('legacy-task','alice','test/receiver','legacy-op','digest',
                'consult','text',1800000100,'working',1,'legacy-attempt',1800000060,
                1800000005,NULL,1,0,NULL,NULL);
            PRAGMA user_version=2;
        ''')
        connection.commit()
        connection.close()
        journal = Journal(path, 'receiver', self.profile, clock=lambda: self.now)
        with journal.transaction() as db:
            row = dict(db.execute('SELECT * FROM tasks WHERE id=?', ('legacy-task',)).fetchone())
        self.assertEqual(row['dispatch_state'], 'unknown')
        self.assertEqual(row['retry_disposition'], 'manual_reconcile')
        self.assertEqual(row['generation'], 1)
        self.assertIsNone(journal.claim('legacy-task', 'legacy-attempt', self.now, lost=True))

    def test_http_fixture_commits_before_duplicate_and_serves_result_after_restart(self):
        self.adapter = EchoAdapter()
        self.node = self.open_node()
        with make_server(self.node) as server:
            server_thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.02})
            server_thread.start()
            try:
                def call(request, token='test-token', version='1.0'):
                    with_connection = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=2)
                    try:
                        with_connection.request('POST', '/rpc', json.dumps(request), {
                            'Authorization': f'Bearer {token}', 'Content-Type': 'application/json',
                            'A2A-Version': version,
                        })
                        return json.loads(with_connection.getresponse().read())
                    finally:
                        with_connection.close()

                request = {'jsonrpc': '2.0', 'id': 42, 'method': 'SendMessage', 'params': self.params()}
                self.assertEqual(call(request, token='wrong')['error']['code'], -32050)
                self.assertEqual(call(request, version='0.3')['error']['code'], -32602)
                receipt = call(request)
                self.assertEqual(receipt['id'], 42)
                task_id = receipt['result']['task']['id']
                self.assertEqual(call(request)['result']['task']['id'], task_id)
                restarted = self.open_node()
                self.assertEqual(restarted.dispatch_once(), 1)
                status = call({'id': 43, 'jsonrpc': '2.0', 'method': 'GetTask', 'params': {'id': task_id}})
                self.assertEqual(status['result']['status']['state'], 'TASK_STATE_COMPLETED')
                self.assertEqual(status['result']['artifacts'][0]['parts'], [{'text': 'synthetic input'}])
            finally:
                server.shutdown()
                server_thread.join()

    def test_relay_only_node_denies_native_task_methods(self):
        path = self.path.with_name('relay-only.sqlite')
        journal = Journal.initialize(path, 'relay-epoch', 'relay/vps', clock=lambda: self.now)
        relay = MailboxRouteV2Relay.install(journal)
        node = MyceliumNode(journal, {}, None, pairing=PairingStore.install(journal), profile=journal.profile,
                            mailbox_v2_relay=relay, relay_only=True, clock=lambda: self.now)
        with self.assertRaises(RpcError) as error:
            node.rpc('sender', 'SendMessage', {})
        self.assertEqual(error.exception.code, -32601)
        self.assertEqual(node.dispatch_once(), 0)
        node.close()

    def test_relay_only_node_rejects_native_adapter(self):
        path = self.path.with_name('relay-only-adapter.sqlite')
        journal = Journal.initialize(path, 'relay-epoch', 'relay/vps', clock=lambda: self.now)
        relay = MailboxRouteV2Relay.install(journal)
        with self.assertRaises(ValueError):
            MyceliumNode(journal, {}, EchoAdapter(), pairing=PairingStore.install(journal), profile=journal.profile,
                         mailbox_v2_relay=relay, relay_only=True, clock=lambda: self.now)
