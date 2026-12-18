import asyncio
import json
import os
import queue
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from argparse import Namespace
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import mycelium_group_cli as group
from mycelium_protocol import parse_envelope
from mycelium_transport import TransportError

try:
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client
except ImportError:
    stdio_client = None


class Interrupted(BaseException):
    pass


class GroupChatTests(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.journal = self.home / 'group.sqlite'
        self.specs = []
        self.routes = {}
        for name in ('first', 'second'):
            pair = self.home / ('agent-' + name) / 'peer'
            pair.parent.mkdir()
            pair.write_bytes(b'fixture')
            ca = self.home / (name + '.pem')
            ca.write_bytes(b'fixture')
            self.specs.append([name, 'synthetic', str(ca)])
            route = object.__new__(group.S3eRouteSnapshot)
            for key, value in dict(pairing_id=str(uuid4()), profile='node/' + name,
                                   epoch='fixture-1', _manifest=name.encode()).items():
                object.__setattr__(route, key, value)
            self.routes[pair] = route
        self.clock = True
        self.posts = []
        self.receipts = {}
        self.interrupt = False
        self.before_send = None
        self.enterContext(patch.object(group.S3eRouteSnapshot, 'from_pair',
                                       side_effect=lambda pair, **_: self.routes[pair]))
        self.enterContext(patch.object(group.S3eRouteSnapshot, 'call', autospec=True, side_effect=self.rpc))

    def server(self, *, members=None, rounds=1, ttl=90):
        args = Namespace(members=members or self.specs, rounds=rounds, ttl=ttl,
                         text_only_verified=True, label='test')
        host = dict(owner=object(), host_binding='group-chat-fixture',
                    trusted_clock=lambda: ('test-boot', time.monotonic()) if self.clock else None)
        return group.GroupChatServer(args, self.home, self.journal, host)

    def rpc(self, route, method, params, *, deadline, before_post):
        if method == 'SendMessage' and self.before_send is not None:
            self.before_send()
        if not before_post():
            raise TransportError('claim no longer valid')
        if method == 'ClockSample':
            now = time.time()
            return dict(profile=route.profile, epoch=route.epoch, wall=now, effective=now)
        if method == 'GroupCheck':
            return dict(params, ok=True)
        if method == 'FindReceipt':
            return self.receipts[params['operation_id']]
        self.assertEqual(method, 'SendMessage')
        envelope = parse_envelope(params)
        operation = envelope['operation_id']
        self.posts.append(operation)
        task_id = str(uuid4())
        task = dict(id=task_id, status={'state': 'TASK_STATE_COMPLETED'},
                    metadata={'mycelium': envelope},
                    artifacts=[{'artifactId': task_id, 'parts': [{'text': 'fixture answer'}]}])
        self.receipts[operation] = task
        if self.interrupt:
            raise Interrupted()
        return {'task': task}

    def query(self, sql, params=()):
        with closing(sqlite3.connect(self.journal)) as db:
            return db.execute(sql, params).fetchall()

    def test_exact_replay_ttl_create_only_and_config_mismatch(self):
        server = self.server()
        first, error = server._dispatch('discuss_group', 'request-1', 'Topic')
        self.assertFalse(error)
        self.assertEqual(first['run_state'], 'completed')
        self.assertEqual(len([entry for entry in first['entries'] if 'text' in entry]), 2)
        expiry = self.query('SELECT expires FROM rooms')
        self.assertEqual(server._dispatch('discuss_group', 'request-1', 'Topic'), (first, False))
        self.assertEqual(server._dispatch('group_status', 'request-1', None), (first, False))
        self.assertEqual(server._dispatch('discuss_group', 'request-1', 'Changed'),
                         ({'status': 'request_mismatch'}, True))
        self.assertEqual(self.server(ttl=1)._dispatch('discuss_group', 'request-1', 'Topic'), (first, False))
        self.assertEqual(self.query('SELECT expires FROM rooms'), expiry)
        for config in ({'rounds': 2}, {'members': self.specs[::-1]}):
            changed = self.server(**config)
            self.assertEqual(changed._dispatch('discuss_group', 'request-1', 'Topic'),
                             ({'status': 'request_mismatch'}, True))
        self.assertEqual(len(self.posts), 2)

    def test_busy_before_journal_write_and_stop_commit_boundary(self):
        server = self.server()
        entering = threading.Event()
        proceed = threading.Event()

        def wait_before_post():
            entering.set()
            if not proceed.wait(5):
                raise TimeoutError('fixture did not release')

        self.before_send = wait_before_post
        with ThreadPoolExecutor(max_workers=1) as pool:
            discussion = pool.submit(server._dispatch, 'discuss_group', 'first', 'Topic')
            try:
                self.assertTrue(entering.wait(5))
                with patch.object(server.room, 'configuration', side_effect=AssertionError('journal access')):
                    self.assertEqual(server._dispatch('discuss_group', 'other', 'Other'),
                                     ({'status': 'busy'}, True))
                self.assertEqual(self.query('SELECT count(*) FROM rooms'), [(1,)])
                with patch.object(server.room, '_close_open', side_effect=sqlite3.OperationalError('private path')):
                    with patch.object(group, '_result', side_effect=lambda payload, *, error=False: (payload, error)):
                        stop = Namespace(name='stop_group', arguments={'request_id': 'first'})
                        self.assertEqual(asyncio.run(server.call(None, stop)),
                                         ({'status': 'error', 'error': 'MYCELIUM operation failed'}, True))
                self.assertEqual(self.query('SELECT stopped FROM rooms'), [(0,)])
                stopped, error = server._dispatch('stop_group', 'first', None)
                self.assertFalse(error)
                self.assertTrue(stopped['stopped'])
                self.assertEqual(self.query('SELECT stopped FROM rooms'), [(1,)])
            finally:
                proceed.set()
            result, error = discussion.result(timeout=5)
        self.assertFalse(error)
        self.assertEqual(result['run_state'], 'stopped')
        self.assertEqual(self.posts, [])
        self.assertEqual(server._dispatch('group_status', 'first', None)[0]['run_state'], 'stopped')

    def test_clock_loss_before_first_turn_is_terminal(self):
        server = self.server()
        advance = server.room.advance

        def lose_clock(owner, room):
            self.assertTrue(self.clock, 'run spun after clock loss')
            self.clock = False
            return advance(owner, room)

        with patch.object(server.room, 'advance', side_effect=lose_clock):
            result, error = server._dispatch('discuss_group', 'clock', 'Topic')
        self.assertFalse(error)
        self.assertEqual(result['run_state'], 'blocked')
        self.assertEqual(self.query('SELECT state,last_round FROM group_runs'), [('blocked', 0)])
        self.assertFalse(self.posts)
        self.assertEqual(self.server()._dispatch('discuss_group', 'clock', 'Topic'), (result, False))

    def test_clock_loss_during_creation_leaves_no_orphan_manifest(self):
        server = self.server()
        self.clock = False
        result, error = server._dispatch('discuss_group', 'clock', 'Topic')
        self.assertFalse(error)
        self.assertEqual(result['run_state'], 'blocked')
        self.assertEqual(self.query('SELECT count(*) FROM group_manifests'), [(0,)])
        self.assertEqual(server._dispatch('group_status', 'clock', None), ({'status': 'not_found'}, True))

    def test_clock_loss_after_last_turn_blocks_terminal_commit(self):
        server = self.server(rounds=1)
        advance = server.room.advance

        def finish_then_lose_clock(owner, room):
            result = advance(owner, room)
            self.clock = False
            return result

        with patch.object(server.room, 'advance', side_effect=finish_then_lose_clock):
            result, error = server._dispatch('discuss_group', 'late-clock', 'Topic')
        self.assertFalse(error)
        self.assertEqual(result['run_state'], 'blocked')
        self.assertEqual(self.query('SELECT state FROM group_runs'), [('blocked',)])
        self.assertFalse(any('text' in entry for entry in result['entries']))

    def test_ttl_expiry_after_advance_blocks_terminal_completion(self):
        server = self.server(rounds=1, ttl=1)
        advance = server.room.advance
        expired = False

        def finish_then_expire(owner, room):
            nonlocal expired
            result = advance(owner, room)
            expired = True
            return result

        def terminal_clock(db):
            if expired:
                return self.query('SELECT expires FROM rooms')[0][0] + 1
            return time.monotonic()

        with patch.object(server.room, '_now', side_effect=terminal_clock), \
                patch.object(server.room, 'advance', side_effect=finish_then_expire):
            result, error = server._dispatch('discuss_group', 'late-ttl', 'Topic')
        self.assertFalse(error)
        self.assertEqual(result['run_state'], 'expired')
        self.assertEqual(self.query('SELECT state FROM group_runs'), [('expired',)])
        self.assertFalse(any('text' in entry for entry in result['entries']))

    def test_terminal_return_uses_fresh_stop_state(self):
        server = self.server(rounds=1)
        advance = server.room.advance

        def finish_then_stop(owner, room):
            result = advance(owner, room)
            server.room.stop(owner, room)
            return result

        with patch.object(server.room, 'advance', side_effect=finish_then_stop):
            result, error = server._dispatch('discuss_group', 'stop-race', 'Topic')
        self.assertFalse(error)
        self.assertTrue(result['stopped'])
        self.assertEqual(result['run_state'], 'stopped')

    def test_stop_remains_available_after_config_mismatch(self):
        first = self.server(rounds=1)
        result, error = first._dispatch('discuss_group', 'stop-after-change', 'Topic')
        self.assertFalse(error)
        self.assertEqual(result['run_state'], 'completed')
        changed = self.server(rounds=2)
        stopped, error = changed._dispatch('stop_group', 'stop-after-change', None)
        self.assertFalse(error)
        self.assertTrue(stopped['stopped'])
        self.assertEqual(self.query('SELECT stopped FROM rooms'), [(1,)])

    def test_restart_recovers_remote_receipt_without_resending(self):
        server = self.server()
        self.interrupt = True
        with self.assertRaises(Interrupted):
            server._dispatch('discuss_group', 'restart', 'Topic')
        original, = self.posts
        self.assertEqual(self.query('SELECT attempts,task_id FROM turns WHERE operation_id=?', (original,)),
                         [(1, None)])
        run_id, = self.query('SELECT run_id FROM group_runs')[0]
        self.interrupt = False
        reopened = self.server()
        result, error = reopened._dispatch('discuss_group', 'restart', 'Topic')
        self.assertFalse(error)
        self.assertEqual((result['run_id'], result['run_state']), (run_id, 'completed'))
        self.assertEqual(len(self.posts), 2)
        self.assertEqual(self.posts.count(original), 1)
        self.assertEqual(len([entry for entry in result['entries'] if 'text' in entry]), 2)


class GroupChatStdioTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.home = group._private_home(self.root / 'group', create=True, configure=True)
        self.source = Path(__file__).parent
        ca = str(self.root / 'synthetic-ca.pem')
        self.args = ['--home', str(self.home), 'group', 'chat', '--member', 'first', 'synthetic', ca,
                     '--member', 'second', 'synthetic', ca, '--text-only-verified']

    def test_second_process_is_busy_and_lock_is_released_on_exit(self):
        script = ('import sys, mycelium, mycelium_group_cli as group\n'
                  'async def hold(self):\n print("ready", flush=True)\n sys.stdin.read()\n'
                  'group.GroupChatServer.serve = hold\nmycelium.main(sys.argv[1:])\n')
        holder = subprocess.Popen([sys.executable, '-B', '-c', script, *self.args], cwd=self.source,
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        try:
            lines = queue.Queue()
            threading.Thread(target=lambda: lines.put(holder.stdout.readline()), daemon=True).start()
            self.assertEqual(lines.get(timeout=20).strip(), b'ready')
            journal = self.home / 'group.sqlite'
            before = journal.read_bytes()
            for args in (self.args, self.args[:3] + ['status', str(uuid4())]):
                denied = subprocess.run([sys.executable, '-B', 'mycelium.py', *args], cwd=self.source,
                                        timeout=20, capture_output=True, text=True)
                self.assertEqual(denied.returncode, 1)
                self.assertEqual(denied.stdout, '')
                self.assertEqual(denied.stderr.strip(), 'MYCELIUM: Busy: group home is already in use')
                self.assertEqual(journal.read_bytes(), before)
        finally:
            holder.stdin.close()
            try:
                holder.wait(timeout=10)
            except subprocess.TimeoutExpired:
                holder.kill()
                holder.wait(timeout=5)
            holder.stdout.close()
        self.assertEqual(holder.returncode, 0)
        reopened = subprocess.run([sys.executable, '-B', '-c', script, *self.args], cwd=self.source,
                                  input='', timeout=20, capture_output=True, text=True)
        self.assertEqual((reopened.returncode, reopened.stdout.strip()), (0, 'ready'))

    @unittest.skipUnless(stdio_client, 'MCP SDK is required for the stdio wire test')
    def test_wire_tools_are_group_only_with_no_operator_config(self):
        async def exercise():
            params = StdioServerParameters(command=sys.executable,
                                           args=['-B', str(self.source / 'mycelium.py'), *self.args],
                                           env={'PYTHONPATH': os.environ.get('PYTHONPATH', '')})
            async with stdio_client(params) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    tools = {tool.name: tool.input_schema for tool in (await session.list_tools()).tools}
                    expected = {'discuss_group': {'request_id', 'topic'},
                                'group_status': {'request_id'}, 'stop_group': {'request_id'}}
                    self.assertEqual(tools.keys(), expected.keys())
                    for name, fields in expected.items():
                        self.assertEqual(set(tools[name]['properties']), fields)
                        self.assertEqual(set(tools[name]['required']), fields)
                        self.assertFalse(tools[name]['additionalProperties'])
                    for name, arguments in (('ask_agent', {'request_id': 'fixture', 'question': 'Q'}),
                                            ('discuss_group', {'request_id': 'fixture', 'topic': 'Q', 'ca': 'denied'}),
                                            ('discuss_group', {'request_id': 'fixture', 'topic': '\u00e9' * 1025})):
                        self.assertTrue((await session.call_tool(name, arguments)).is_error)
                    status = await session.call_tool('group_status', {'request_id': 'fixture'})
                    self.assertTrue(status.is_error)
                    self.assertEqual(json.loads(status.content[0].text), {'status': 'not_found'})
        asyncio.run(asyncio.wait_for(exercise(), timeout=20))
