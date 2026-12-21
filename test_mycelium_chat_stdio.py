import asyncio
import hashlib
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

try:
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client
except ImportError:  # pragma: no cover - exercised by the skip condition
    ClientSession = StdioServerParameters = stdio_client = None

import mycelium_enrollment as enrollment
from mycelium_node import EchoAdapter, MyceliumNode, make_server
from mycelium_pairing import PairingStore
from mycelium_store import Journal


def _openssl_executable():
    """Find OpenSSL in the normal process PATH or a standard Git install."""
    found = shutil.which('openssl')
    if found:
        return found
    for root in filter(None, (os.environ.get('ProgramFiles'),
                              os.environ.get('ProgramFiles(x86)'))):
        candidate = Path(root) / 'Git' / 'usr' / 'bin' / 'openssl.exe'
        if candidate.is_file():
            return str(candidate)
    return None


OPENSSL = _openssl_executable()


@unittest.skipUnless(OPENSSL and stdio_client,
                     'Hermes MCP SDK and OpenSSL are required')
class MyceliumChatStdioTests(unittest.TestCase):
    def test_portable_stdio_chat_over_https_loopback(self):
        with tempfile.TemporaryDirectory(prefix='mycelium-chat-stdio-') as scratch:
            root = Path(scratch)
            cert, key = root / 'cert.pem', root / 'key.pem'
            subprocess.run([
                OPENSSL, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                '-subj', '/CN=localhost', '-addext', 'subjectAltName=IP:127.0.0.1',
                '-keyout', str(key), '-out', str(cert),
            ], check=True, capture_output=True, env=self._openssl_env())
            der = ssl.PEM_cert_to_DER_cert(cert.read_text('ascii'))
            fingerprint = 'sha256:' + hashlib.sha256(der).hexdigest()

            receiver_db = root / 'receiver.sqlite'
            identity = Journal.initialize(receiver_db, 'receiver-epoch', 'vps/echo')
            store = PairingStore.install(identity)
            with socket_free_port() as port:
                endpoint = f'https://127.0.0.1:{port}/v1/mycelium/pair'
                invite = store.create_invite(endpoint, fingerprint, ['consult', 'status.read'])
                node = MyceliumNode(identity, {}, EchoAdapter(), profile='vps/echo', pairing=store)
                tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                tls.load_cert_chain(cert, key)
                service = enrollment.EnrollmentService(store, endpoint, fingerprint)
                server = make_server(node, port, enrollment=service, tls=tls)
                http = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': .05})
                worker = threading.Thread(target=node.run, kwargs={'interval': .02})
                http.start()
                worker.start()
                try:
                    client_home = root / 'client'
                    client_home.mkdir()
                    enrollment.connect(
                        client_home / 'peer', invite.public(), invite.secret, 'stdio-test',
                        ['consult', 'status.read'], ca_file=cert,
                    )
                    pyz = root / 'mycelium.pyz'
                    python = Path(sys.executable)
                    subprocess.run([str(python), '-B', 'build_mycelium.py', str(pyz)],
                                   cwd=Path(__file__).parent, check=True,
                                   capture_output=True, text=True)
                    result = asyncio.run(asyncio.wait_for(
                        self._exercise_stdio(python, pyz, client_home, cert, identity), timeout=30))
                    self.assertEqual(result['first']['status'], 'prepared')
                    self.assertTrue(result['first']['approval_required'])
                    self.assertEqual(result['repeat'], result['first'])
                    self.assertTrue(result['conflict_is_error'])
                    self.assertEqual(result['conflict'], {
                        'status': 'error', 'error': 'MYCELIUM operation failed'})
                    self.assertEqual(result['before_approve'], 0)

                    preview = json.loads(subprocess.check_output([
                        str(python), '-B', str(pyz), '--home', str(client_home),
                        'preview', result['first']['operation_id'], '--ca', str(cert),
                    ], timeout=15))
                    self.assertEqual(preview['text'], 'first question')
                    self.assertEqual(preview['destination'], 'vps/echo')
                    approved = subprocess.run([
                        str(python), '-B', str(pyz), '--home', str(client_home),
                        'approve', result['first']['operation_id'], '--ca', str(cert),
                        '--digest', preview['digest'],
                    ], check=False, capture_output=True, text=True, timeout=30)
                    self.assertEqual(approved.returncode, 0, approved.stderr)
                    self.assertEqual(self._task_count(identity), 1)

                    receipt = asyncio.run(asyncio.wait_for(
                        self._read_receipt_stdio(python, pyz, client_home, cert,
                                                 result['first']['operation_id']), timeout=30))
                    self.assertEqual(receipt, {
                        'operation_id': result['first']['operation_id'],
                        'answer': 'first question',
                    })
                    # The MCP receipt path is read-only and must not dispatch again.
                    self.assertEqual(self._task_count(identity), 1)
                finally:
                    node.close()
                    server.shutdown()
                    worker.join(timeout=5)
                    http.join(timeout=5)
                    server.server_close()


    async def _exercise_stdio(self, python, pyz, home, cert, identity):
        env_names = {'PATH', 'PATHEXT', 'SYSTEMROOT', 'WINDIR', 'USERPROFILE', 'HOME',
                     'TEMP', 'TMP', 'COMSPEC', 'LOCALAPPDATA', 'APPDATA'}
        params = StdioServerParameters(
            command=str(python),
            args=['-B', str(pyz), '--home', str(home), 'chat', '--ca', str(cert)],
            env={name: value for name, value in os.environ.items() if name.upper() in env_names},
        )
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                first = await session.call_tool('ask_agent', {
                    'question': 'first question', 'request_id': 'stable_1'})
                repeated = await session.call_tool('ask_agent', {
                    'question': 'first question', 'request_id': 'stable_1'})
                conflict = await session.call_tool('ask_agent', {
                    'question': 'different question', 'request_id': 'stable_1'})
                first_value = self._value(first)
                repeated_value = self._value(repeated)
                for response in (first, repeated):
                    self.assertFalse(response.is_error)
                return {
                    'first': first_value,
                    'repeat': repeated_value,
                    'conflict_is_error': conflict.is_error,
                    'conflict': self._value(conflict),
                    'before_approve': self._task_count(identity),
                }

    async def _read_receipt_stdio(self, python, pyz, home, cert, operation_id):
        env_names = {'PATH', 'PATHEXT', 'SYSTEMROOT', 'WINDIR', 'USERPROFILE', 'HOME',
                     'TEMP', 'TMP', 'COMSPEC', 'LOCALAPPDATA', 'APPDATA'}
        params = StdioServerParameters(
            command=str(python),
            args=['-B', str(pyz), '--home', str(home), 'chat', '--ca', str(cert)],
            env={name: value for name, value in os.environ.items() if name.upper() in env_names},
        )
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                response = await session.call_tool('read_receipt', {
                    'operation_id': operation_id})
                self.assertFalse(response.is_error)
                return self._value(response)

    @staticmethod
    def _task_count(identity):
        with identity.transaction() as connection:
            return connection.execute('SELECT count(*) FROM tasks').fetchone()[0]

    @staticmethod
    def _openssl_env():
        env = os.environ.copy()
        parent = str(Path(OPENSSL).parent)
        env['PATH'] = parent + os.pathsep + env.get('PATH', '')
        return env

    @staticmethod
    def _value(response):
        return json.loads(next(item.text for item in response.content if hasattr(item, 'text')))


@unittest.skipUnless(stdio_client, 'Hermes MCP SDK is required')
class MyceliumChatSyntheticStdioTests(unittest.IsolatedAsyncioTestCase):
    """Exercise the MCP stdio boundary with a durable, non-dispatching sender."""

    async def test_restart_after_lost_response_reuses_prepare_without_dispatch(self):
        with tempfile.TemporaryDirectory(prefix='mycelium-chat-synthetic-') as scratch:
            root = Path(scratch)
            state = root / 'sender-state.json'
            child = root / 'synthetic_server.py'
            child.write_text(self._child_source(), encoding='utf-8')
            env_names = {
                'PATH', 'PATHEXT', 'SYSTEMROOT', 'WINDIR', 'USERPROFILE', 'HOME',
                'TEMP', 'TMP', 'COMSPEC', 'LOCALAPPDATA', 'APPDATA', 'PYTHONPATH',
            }
            env = {name: value for name, value in os.environ.items()
                   if name.upper() in env_names}
            repo = str(Path(__file__).parent)
            env['PYTHONPATH'] = repo + os.pathsep + env.get('PYTHONPATH', '')
            python = Path(sys.executable)

            # Deliberately discard the first MCP result to model a client-side
            # response loss. The durable synthetic sender still records prepare.
            await self._ask_once(python, child, state, env, 'lost question', 'stable_1',
                                 discard=True)
            second = await self._ask_once(
                python, child, state, env, 'lost question', 'stable_1')
            self.assertEqual(second, {
                'operation_id': 'synthetic:stable_1',
                'status': 'prepared',
                'approval_required': True,
            })

            receipt = await self._receipt_once(
                python, child, state, env, 'synthetic:stable_1')
            self.assertEqual(receipt, {
                'operation_id': 'synthetic:stable_1',
                'answer': None,
            })

            saved = json.loads(state.read_text(encoding='utf-8'))
            self.assertEqual(saved['native_dispatches'], 0)
            self.assertEqual(saved['requests'], {
                'stable_1': {
                    'question': 'lost question',
                    'operation_id': 'synthetic:stable_1',
                },
            })
            self.assertEqual(saved['ask_calls'], 2)

    async def _ask_once(self, python, child, state, env, question, request_id, *, discard=False):
        result = await self._call_once(
            python, child, state, env, 'ask_agent',
            {'question': question, 'request_id': request_id})
        if discard:
            return None
        return result

    async def _receipt_once(self, python, child, state, env, operation_id):
        return await self._call_once(
            python, child, state, env, 'read_receipt', {'operation_id': operation_id})

    async def _call_once(self, python, child, state, env, name, arguments):
        params = StdioServerParameters(
            command=str(python),
            args=['-B', str(child), '--state', str(state)],
            env=env,
        )
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                response = await session.call_tool(name, arguments)
                self.assertFalse(response.is_error)
                return json.loads(next(item.text for item in response.content
                                       if hasattr(item, 'text')))

    @staticmethod
    def _child_source():
        return '''
import argparse
import json
from argparse import Namespace
from pathlib import Path

import mycelium_chat

parser = argparse.ArgumentParser()
parser.add_argument('--state', type=Path, required=True)
args = parser.parse_args()
state_path = args.state

def load():
    if not state_path.exists():
        return {'requests': {}, 'ask_calls': 0, 'native_dispatches': 0}
    return json.loads(state_path.read_text(encoding='utf-8'))

def save(state):
    state_path.write_text(json.dumps(state, sort_keys=True), encoding='utf-8')

def sender(command):
    state = load()
    if command.cmd == 'ask':
        state['ask_calls'] += 1
        entry = state['requests'].get(command.request_id)
        if entry is not None:
            if entry['question'] != command.text:
                raise ValueError('Request ID already used for a different question')
        else:
            entry = {
                'question': command.text,
                'operation_id': 'synthetic:' + command.request_id,
            }
            state['requests'][command.request_id] = entry
        if command.operator_approved:
            state['native_dispatches'] += 1
        save(state)
        return {
            'operation_id': entry['operation_id'],
            'state': 'prepared',
            'approval_required': True,
        }
    if command.cmd == 'receipt':
        save(state)
        return {'operation_id': command.id}
    raise ValueError('unsupported command')

mycelium_chat.mycelium.sender = sender
mycelium_chat.run(Namespace(home=state_path.parent, ca=None, label='synthetic-chat'))
'''


class socket_free_port:
    def __init__(self):
        self.socket = socket.socket()

    def __enter__(self):
        self.socket.bind(('127.0.0.1', 0))
        port = self.socket.getsockname()[1]
        self.socket.close()
        return port

    def __exit__(self, *_):
        return False


if __name__ == '__main__':
    unittest.main()
