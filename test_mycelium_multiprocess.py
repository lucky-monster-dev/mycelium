import hashlib
import multiprocessing
import sqlite3
import tempfile
import threading
import unittest
from contextlib import closing
from pathlib import Path
from uuid import uuid4

from mycelium_node import MyceliumNode, Observation, make_server
from mycelium_mailbox_v2 import MailboxRouteV2Relay
from mycelium_outbox import Outbox, Route
from mycelium_pairing import PairingStore
from mycelium_store import Journal
from mycelium_transport import RpcClient


class CountingAdapter:
    def start(self, task):
        return Observation('completed', 'synthetic-native', 'synthetic answer')

    def observe(self, task):
        return Observation('missing')


def send_from_process(outbox_path, url, operation_id, start, ready, results):
    client = RpcClient(url, 'receiver-token', timeout=5)
    outbox = Outbox(
        outbox_path,
        'alice-generation',
        principal='alice',
        route=Route(client, 'receiver-token'),
        clock=lambda: 1800000000,
    )
    ready.put(True)
    start.wait(5)
    try:
        row = outbox.send(operation_id)
        results.put({'state': row['state'], 'task_id': row['task_id']})
    except Exception as error:
        results.put({'error': type(error).__name__, 'message': str(error)})


def mailbox_relay_from_process(journal_path, epoch, profile, action, actor, binding_id,
                               operation_id, envelope, results):
    try:
        journal = Journal(journal_path, epoch, profile)
        relay = MailboxRouteV2Relay(journal)
        if action == 'poll':
            results.put({'envelope': relay.poll(actor, binding_id)})
        elif action == 'ack':
            results.put({'ack': relay.ack(actor, binding_id, envelope['mailbox_id'], operation_id,
                                         envelope['delivery_receipt'], envelope['envelope_digest'])})
        else:
            raise AssertionError(action)
    except Exception as error:
        results.put({'error': type(error).__name__, 'message': str(error)})


class MyceliumMultiprocessTests(unittest.TestCase):
    def test_mailbox_relay_restart_delivers_and_acks_persisted_put(self):
        context = multiprocessing.get_context('spawn')
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temporary:
            root = Path(temporary)
            now = 1_900_000_000
            journal = Journal.initialize(root / 'relay.sqlite', 'relay-epoch', 'relay/vps',
                                         clock=lambda: now)
            pairs = PairingStore.install(journal)
            relay = MailboxRouteV2Relay.install(journal)
            def pair(role):
                capabilities = [role, 'status.read']
                invite = pairs.create_invite('https://relay.example.test/v1/mycelium/pair',
                                             'sha256:' + 'ab' * 32, capabilities)
                return pairs.accept(invite.public(), invite.secret, role,
                                    verifier=hashlib.sha256(role.encode()).hexdigest(),
                                    requested_capabilities=capabilities)['principal']
            sender = pair('mailbox.write')
            recipient = pair('mailbox.read')
            route = relay.create_route(sender, recipient, 'mailbox:recipient',
                                       'recipient/hermes', 'recipient-epoch')
            binding_id = route['binding_id']
            operation = 'sender:' + str(uuid4())
            put = relay.put(sender, binding_id, operation, b'process-restart', now + 30)
            results = context.Queue()
            poller = context.Process(target=mailbox_relay_from_process,
                                     args=(str(root / 'relay.sqlite'), 'relay-epoch', 'relay/vps',
                                            'poll', recipient, binding_id, operation, None, results))
            poller.start()
            poller.join(10)
            self.assertFalse(poller.is_alive())
            self.assertEqual(poller.exitcode, 0)
            polled = results.get(timeout=5)
            self.assertNotIn('error', polled)
            envelope = polled['envelope']
            self.assertEqual(envelope['mailbox_id'], put['mailbox_id'])
            acked = context.Process(target=mailbox_relay_from_process,
                                    args=(str(root / 'relay.sqlite'), 'relay-epoch', 'relay/vps',
                                          'ack', recipient, binding_id, operation, envelope, results))
            acked.start()
            acked.join(10)
            self.assertFalse(acked.is_alive())
            self.assertEqual(acked.exitcode, 0)
            result = results.get(timeout=5)
            self.assertNotIn('error', result)
            self.assertEqual(result['ack']['status'], 'acked')
            self.assertIsNone(relay.poll(recipient, binding_id))
    def test_two_spawned_processes_send_one_outbox_id_once(self):
        context = multiprocessing.get_context('spawn')
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temporary:
            root = Path(temporary)
            now = 1800000000
            receiver = Journal.initialize(
                root / 'receiver.sqlite',
                'receiver-epoch',
                'test/receiver',
                clock=lambda: now,
            )
            node = MyceliumNode(
                receiver,
                {'alice': 'receiver-token'},
                CountingAdapter(),
                profile='test/receiver',
                clock=lambda: now,
            )
            for capability in ('consult', 'status.read'):
                receiver.set_grant('alice', 'test/receiver', capability, True)

            server = make_server(node)
            server_thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.02})
            server_thread.start()
            self.addCleanup(server_thread.join, 3)
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)

            client = RpcClient(
                f'http://127.0.0.1:{server.server_port}/rpc',
                'receiver-token',
                timeout=5,
            )
            sender = Outbox.initialize(
                root / 'sender.sqlite',
                'alice-generation',
                principal='alice',
                route=Route(client, 'receiver-token'),
                clock=lambda: now,
            )
            send_grant = sender.grant('test/receiver', 'consult')
            read_grant = sender.grant('test/receiver', 'status.read')
            prepared = sender.prepare(
                'test/receiver',
                'consult',
                'same operation from two processes',
                now + 180,
                receiver_epoch='receiver-epoch',
                send_grant=send_grant,
                read_grant=read_grant,
                operation_id=f'alice-generation:{uuid4()}',
            )

            sender.approve(prepared['operation_id'], 'multiprocess-fixture')

            start = context.Event()
            ready = context.Queue()
            results = context.Queue()
            processes = [
                context.Process(
                    target=send_from_process,
                    args=(
                        str(root / 'sender.sqlite'),
                        f'http://127.0.0.1:{server.server_port}/rpc',
                        prepared['operation_id'],
                        start,
                        ready,
                        results,
                    ),
                )
                for _ in range(2)
            ]
            started = []
            try:
                for process in processes:
                    process.start()
                    started.append(process)
                self.assertEqual(ready.get(timeout=10), True)
                self.assertEqual(ready.get(timeout=10), True)
                start.set()
                for process in processes:
                    process.join(10)
                self.assertTrue(all(not process.is_alive() for process in processes))
                self.assertTrue(all(process.exitcode == 0 for process in processes))

                child_results = [results.get(timeout=5) for _ in processes]
            finally:
                start.set()
                for process in started:
                    if process.is_alive():
                        process.terminate()
                    process.join(5)

            server.shutdown()
            server.server_close()
            server_thread.join(3)

            self.assertTrue(all('error' not in result for result in child_results), child_results)
            self.assertTrue(all(result['state'] in ('accepted', 'sending') for result in child_results))

            with closing(sqlite3.connect(root / 'sender.sqlite')) as connection:
                outbox_row = connection.execute(
                    'SELECT state, send_attempts, task_id FROM outbox WHERE operation_id=?',
                    (prepared['operation_id'],),
                ).fetchone()
            self.assertEqual(outbox_row[0], 'accepted')
            self.assertEqual(outbox_row[1], 1)
            self.assertIsNotNone(outbox_row[2])

            with closing(sqlite3.connect(root / 'receiver.sqlite')) as connection:
                task_rows = connection.execute(
                    'SELECT id, operation_id FROM tasks WHERE operation_id=?',
                    (prepared['operation_id'],),
                ).fetchall()
            self.assertEqual(len(task_rows), 1)
            self.assertEqual(task_rows[0][0], outbox_row[2])


if __name__ == '__main__':
    unittest.main()
