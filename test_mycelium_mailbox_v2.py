import base64
import hashlib
import tempfile
import unittest
from pathlib import Path
from uuid import uuid4

from mycelium_mailbox_v2 import MailboxRouteV2Inbox, MailboxRouteV2Relay
from mycelium_pairing import PairingStore
from mycelium_protocol import RpcError
from mycelium_store import Journal
from mycelium_mailbox_worker import MailboxDeliveryWorkerV2
from mycelium_mailbox_sender import MailboxRouteV2Sender


class MailboxRouteV2Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.now = 1_900_000_000
        self.clock = lambda: self.now
        self.relay_journal = Journal.initialize(Path(self.tmp.name) / 'relay.sqlite', 'relay-epoch',
                                                'relay/vps', clock=self.clock)
        self.recipient_journal = Journal.initialize(Path(self.tmp.name) / 'recipient.sqlite',
                                                    'recipient-epoch', 'recipient/hermes', clock=self.clock)
        self.relay_pairs = PairingStore.install(self.relay_journal)
        self.relay = MailboxRouteV2Relay.install(self.relay_journal)
        self.inbox = MailboxRouteV2Inbox(self.recipient_journal, 'relay/vps')
        def pair(role):
            caps = [role, 'status.read']
            invite = self.relay_pairs.create_invite('https://relay.example.test/v1/mycelium/pair',
                                                    'sha256:' + 'ab' * 32, caps)
            return self.relay_pairs.accept(invite.public(), invite.secret, role,
                verifier=hashlib.sha256(role.encode()).hexdigest(), requested_capabilities=caps)['principal']
        self.sender = pair('mailbox.write')
        self.recipient = pair('mailbox.read')
        self.route = self.relay.create_route(self.sender, self.recipient, 'mailbox:recipient',
                                             self.recipient_journal.profile, self.recipient_journal.epoch)
        self.inbox.install_descriptor(self.route)

    def operation(self):
        return 'sender:' + str(uuid4())

    def test_put_poll_accept_ack_across_distinct_journals(self):
        operation = self.operation()
        put = self.relay.put(self.sender, self.route['binding_id'], operation, b'opaque', self.now + 30)
        envelope = self.relay.poll(self.recipient, self.route['binding_id'])
        accepted = self.inbox.accept(envelope)
        ack = self.relay.ack(self.recipient, self.route['binding_id'], envelope['mailbox_id'],
                             operation, envelope['delivery_receipt'], envelope['envelope_digest'])
        self.assertEqual(put['mailbox_id'], envelope['mailbox_id'])
        self.assertEqual(accepted['ciphertext'], b'opaque')
        self.assertEqual(ack['status'], 'acked')
        with self.relay_journal.transaction() as db:
            self.assertIsNone(db.execute("SELECT name FROM sqlite_master WHERE name='mailbox_v2_inbox'").fetchone())
        with self.recipient_journal.transaction() as db:
            self.assertIsNone(db.execute("SELECT name FROM sqlite_master WHERE name='mailbox_v2_items'").fetchone())

    def test_route_descriptor_digest_and_recipient_generation_are_bound(self):
        bad = dict(self.route, descriptor_digest='sha256:' + '0' * 64)
        with self.assertRaises(RpcError):
            self.inbox.install_descriptor(bad)

    def test_route_requires_distinct_sender_and_recipient_principals(self):
        with self.assertRaises(RpcError):
            self.relay.create_route(self.sender, self.sender, 'mailbox:recipient',
                                    self.recipient_journal.profile, self.recipient_journal.epoch)
        bad = dict(self.route, receiver_epoch='old-epoch')
        body = dict(bad)
        body.pop('descriptor_digest')
        bad['descriptor_digest'] = 'sha256:' + hashlib.sha256(
            __import__('mycelium_protocol').canonical_json(body).encode('ascii')).hexdigest()
        with self.assertRaises(RpcError):
            self.inbox.install_descriptor(bad)

    def test_replay_put_and_lost_ack_are_idempotent(self):
        operation = self.operation()
        first = self.relay.put(self.sender, self.route['binding_id'], operation, b'one', self.now + 30)
        replay = self.relay.put(self.sender, self.route['binding_id'], operation, b'one', self.now + 30)
        self.assertEqual(first['mailbox_id'], replay['mailbox_id'])
        envelope = self.relay.poll(self.recipient, self.route['binding_id'])
        self.inbox.accept(envelope)
        self.assertEqual(self.inbox.accept(envelope)['mailbox_id'], envelope['mailbox_id'])
        ack_args = (self.recipient, self.route['binding_id'], envelope['mailbox_id'], operation,
                    envelope['delivery_receipt'], envelope['envelope_digest'])
        self.assertEqual(self.relay.ack(*ack_args)['status'], 'acked')
        self.assertEqual(self.relay.ack(*ack_args)['status'], 'acked')
        with self.assertRaises(RpcError):
            self.relay.put(self.sender, self.route['binding_id'], operation, b'two', self.now + 30)

    def test_malformed_expiry_is_protocol_error_and_does_not_break_delivery(self):
        operation = self.operation()
        self.relay.put(self.sender, self.route['binding_id'], operation, b'expiry', self.now + 30)
        envelope = self.relay.poll(self.recipient, self.route['binding_id'])
        envelope['expires_at'] = 'not-a-number'
        envelope['envelope_digest'] = MailboxRouteV2Inbox._digest(
            self.route['descriptor_digest'], envelope['operation_id'], envelope['envelope_version'],
            envelope['expires_at'], envelope['ciphertext'])
        with self.assertRaises(RpcError) as failure:
            self.inbox.accept(envelope)
        self.assertEqual(failure.exception.code, -32602)
        accepted = self.inbox.accept(self.relay.poll(self.recipient, self.route['binding_id']))
        self.assertEqual(accepted['ciphertext'], b'expiry')

    def test_foreign_binding_and_revoke_block_both_owners(self):
        operation = self.operation()
        self.relay.put(self.sender, self.route['binding_id'], operation, b'opaque', self.now + 30)
        with self.assertRaises(RpcError):
            self.relay.poll('pair:other', self.route['binding_id'])
        self.relay.revoke(self.route['binding_id'])
        with self.assertRaises(RpcError):
            self.relay.poll(self.recipient, self.route['binding_id'])
        self.inbox.revoke(self.route['binding_id'])
        with self.assertRaises(RpcError):
            self.inbox.accept({'wrong': True})

    def test_local_revoke_survives_worker_restart_and_descriptor_is_immutable(self):
        from mycelium_mailbox_worker import MailboxDeliveryWorkerV2

        self.inbox.revoke(self.route['binding_id'])
        # A fresh worker re-installs the persisted descriptor. It must not
        # reactivate a route that the recipient revoked before the restart.
        class Rpc:
            def call(self, method, params):
                raise AssertionError('RPC must not be reached by this constructor test')
        worker = MailboxDeliveryWorkerV2(self.recipient_journal, Rpc(), 'relay/vps', self.route)
        self.assertEqual(worker.binding_id, self.route['binding_id'])
        with self.assertRaises(RpcError) as denied:
            worker.poll_once()
        self.assertEqual(denied.exception.code, -32050)

        changed = dict(self.route, sender_principal='pair:other')
        body = dict(changed)
        body.pop('descriptor_digest')
        changed['descriptor_digest'] = 'sha256:' + hashlib.sha256(
            __import__('mycelium_protocol').canonical_json(body).encode('ascii')).hexdigest()
        with self.assertRaises(RpcError):
            self.inbox.install_descriptor(changed)

    def test_sender_journal_records_put_before_rpc_and_reuses_operation(self):
        sender_journal = Journal.initialize(Path(self.tmp.name) / 'sender.sqlite',
                                            'sender-epoch', 'sender/hermes', clock=self.clock)
        class Rpc:
            def __init__(self):
                self.calls = 0
            def call(self, method, params):
                self.calls += 1
                self.assert_method = method
                return self.relay.put(self.sender, params['binding_id'], params['operation_id'],
                                      base64.b64decode(params['ciphertext']), params['expires_at'],
                                      params['envelope_version'])
        rpc = Rpc()
        rpc.relay = self.relay
        rpc.sender = self.sender
        sender = MailboxRouteV2Sender(sender_journal, rpc, self.route, self.sender)
        operation = self.operation()
        first = sender.put(operation, b'sender-v2', self.now + 30)
        second = sender.put(operation, b'sender-v2', self.now + 30)
        self.assertEqual(first['mailbox_id'], second['mailbox_id'])
        self.assertEqual(rpc.calls, 1)
        with sender_journal.transaction() as db:
            self.assertEqual(db.execute('SELECT state FROM mailbox_v2_outbox').fetchone()[0], 'accepted')

    def test_sender_rejects_receipt_for_another_route(self):
        sender_journal = Journal.initialize(Path(self.tmp.name) / 'sender-bad-receipt.sqlite',
                                            'sender-epoch', 'sender/hermes', clock=self.clock)
        class Rpc:
            def call(self, method, params):
                return {'mailbox_id': str(uuid4()), 'binding_id': str(uuid4()),
                        'envelope_digest': 'sha256:' + '0' * 64}
        sender = MailboxRouteV2Sender(sender_journal, Rpc(), self.route, self.sender)
        with self.assertRaises(RpcError):
            sender.put(self.operation(), b'bad-receipt', self.now + 30)

    def test_only_ack_replays_during_grace_after_expiry(self):
        operation = self.operation()
        self.relay.put(self.sender, self.route['binding_id'], operation, b'grace', self.now + 1)
        envelope = self.relay.poll(self.recipient, self.route['binding_id'])
        self.now += 2
        replay = self.relay.poll(self.recipient, self.route['binding_id'])
        self.assertIsNone(replay)
        ack = self.relay.ack(self.recipient, self.route['binding_id'], envelope['mailbox_id'], operation,
                             envelope['delivery_receipt'], envelope['envelope_digest'])
        self.assertEqual(ack['status'], 'acked')

    def test_put_receipt_replays_after_cleanup_from_tombstone(self):
        operation = self.operation()
        expires = self.now + 1
        first = self.relay.put(self.sender, self.route['binding_id'], operation, b'cleanup', expires)
        self.inbox.accept(self.relay.poll(self.recipient, self.route['binding_id']))
        self.relay.ack(self.recipient, self.route['binding_id'], first['mailbox_id'], operation,
                       'mbx2:' + first['mailbox_id'], first['envelope_digest'])
        self.now += 62
        self.assertEqual(self.relay.cleanup(), 1)
        replay = self.relay.put(self.sender, self.route['binding_id'], operation, b'cleanup', expires)
        self.assertEqual(replay['mailbox_id'], first['mailbox_id'])

    def test_ack_commit_then_lost_response_is_retried_from_recipient_journal(self):
        operation = self.operation()
        self.relay.put(self.sender, self.route['binding_id'], operation, b'ack-commit', self.now + 30)
        class Rpc:
            def __init__(self):
                self.ack_calls = 0
                self.poll_calls = 0
            def call(self, method, params):
                if method == 'MailboxPollV2':
                    self.poll_calls += 1
                    value = self.relay.poll(self.recipient, params['binding_id'])
                    return dict(value, ciphertext=base64.b64encode(value['ciphertext']).decode('ascii')) if value else None
                if method == 'MailboxAckV2':
                    self.ack_calls += 1
                    result = self.relay.ack(self.recipient, params['binding_id'], params['mailbox_id'],
                                            params['operation_id'], params['delivery_receipt'],
                                            params['envelope_digest'])
                    if self.ack_calls == 1:
                        raise OSError('lost response after relay commit')
                    return result
                raise AssertionError(method)
        rpc = Rpc()
        rpc.relay, rpc.recipient = self.relay, self.recipient
        worker = MailboxDeliveryWorkerV2(self.recipient_journal, rpc, 'relay/vps', self.route)
        with self.assertRaises(OSError):
            worker.poll_once()
        result = worker.poll_once()
        self.assertEqual(result['ack']['status'], 'acked')
        self.assertEqual(rpc.poll_calls, 1)
        self.assertEqual(rpc.ack_calls, 2)

    def test_role_fences(self):
        from unittest.mock import Mock
        from mycelium_node import MyceliumNode, EchoAdapter
        with self.assertRaises(ValueError):
            MyceliumNode(self.relay_journal, {}, EchoAdapter(), profile=self.relay_journal.profile,
                         pairing=self.relay_pairs)
        for journal in (self.relay_journal, self.recipient_journal):
            with self.assertRaises(ValueError):
                MailboxRouteV2Sender(journal, Mock(), self.route, self.sender)
        journal = Journal.initialize(Path(self.tmp.name) / 'src.sqlite', 'epoch', 'sender/test')
        MailboxRouteV2Sender(journal, Mock(), self.route, self.sender)
        with self.assertRaises(ValueError):
            MailboxRouteV2Relay.install(journal)
        with self.assertRaises(ValueError):
            MailboxRouteV2Inbox(journal, 'relay/vps')

    def test_isolation_and_revoke(self):
        binding = self.route['binding_id']
        self.relay.put(self.sender, binding, self.operation(), b'opaque', self.now + 10)
        value = self.relay.poll(self.recipient, binding)
        self.inbox.accept(value)
        other = self.relay.create_route(self.sender, self.recipient, 'second',
                                        self.recipient_journal.profile, self.recipient_journal.epoch)
        self.inbox.install_descriptor(other)
        self.assertIsNone(self.inbox.pending(other['binding_id']))
        self.relay_pairs.revoke(self.sender[5:])
        with self.assertRaises(RpcError):
            self.relay.poll(self.recipient, binding)
        self.assertIsNotNone(self.inbox.pending(binding))
        self.inbox.revoke(binding)
        with self.assertRaises(RpcError):
            self.inbox.pending(binding)

    def test_inbox_and_ack_roll_back_together(self):
        import sqlite3
        binding = self.route['binding_id']
        self.relay.put(self.sender, binding, self.operation(), b'atomic', self.now + 10)
        envelope = self.relay.poll(self.recipient, binding)
        with self.recipient_journal.transaction() as db:
            db.execute("""CREATE TRIGGER reject_ack BEFORE INSERT ON mailbox_v2_pending_acks
                BEGIN SELECT RAISE(ABORT,'simulated failure'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.inbox.accept(envelope)
        with self.recipient_journal.transaction() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM mailbox_v2_inbox').fetchone()[0], 0)

    def test_recipient_inbox_never_creates_native_tasks(self):
        envelope = self.relay.poll(self.recipient, self.route['binding_id'])
        self.assertIsNone(envelope)
        with self.relay_journal.transaction() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM tasks').fetchone()[0], 0)

    def test_v2_worker_uses_relay_rpc_and_replays_after_lost_ack(self):
        operation = self.operation()
        self.relay.put(self.sender, self.route['binding_id'], operation, b'worker-v2', self.now + 30)
        class Rpc:
            def __init__(self):
                self.ack_attempts = 0
            def call(self, method, params):
                if method == 'MailboxPollV2':
                    result = self.relay.poll(self.recipient, params['binding_id'])
                    if result is not None:
                        result = dict(result, ciphertext=base64.b64encode(result['ciphertext']).decode('ascii'))
                    return result
                if method == 'MailboxAckV2':
                    self.ack_attempts += 1
                    if self.ack_attempts == 1:
                        raise OSError('lost v2 ack')
                    return self.relay.ack(self.recipient, params['binding_id'], params['mailbox_id'],
                                          params['operation_id'], params['delivery_receipt'],
                                          params['envelope_digest'])
                raise AssertionError(method)
        rpc = Rpc()
        rpc.relay = self.relay
        rpc.recipient = self.recipient
        worker = MailboxDeliveryWorkerV2(self.recipient_journal, rpc, 'relay/vps', self.route)
        with self.assertRaises(OSError):
            worker.poll_once()
        second = worker.poll_once()
        self.assertEqual(second['envelope']['ciphertext'], b'worker-v2')
        self.assertEqual(second['ack']['status'], 'acked')
        with self.recipient_journal.transaction() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM mailbox_v2_inbox').fetchone()[0], 1)
        with self.recipient_journal.transaction() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM tasks').fetchone()[0], 0)


if __name__ == '__main__':
    unittest.main()
