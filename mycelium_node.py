import base64
import binascii
import hmac
import json
import re
import socket
import sqlite3
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from uuid import UUID

from mycelium_store import Journal
from mycelium_protocol import A2A_VERSION, MAX_ENVELOPE_BYTES, MAX_TEXT_BYTES, PROFILE, RpcError, parse_envelope, task_correlation, valid_id


TASK_STATES = {
    'submitted': 'TASK_STATE_SUBMITTED',
    'working': 'TASK_STATE_WORKING',
    'completed': 'TASK_STATE_COMPLETED',
    'failed': 'TASK_STATE_FAILED',
    'cancel_pending': 'TASK_STATE_WORKING',
    'canceled': 'TASK_STATE_CANCELED',
}


@dataclass(frozen=True)
class Observation:
    state: str
    native_ref: str | None = None
    result: str | None = None
    native_identity: str | None = None
    payload_digest: str | None = None
    generation: int | None = None
    dispatch_proof: str | None = None
    retry_disposition: str | None = None


class EchoAdapter:
    def start(self, task):
        return Observation('completed', task['attempt_id'], task['text'])

    def observe(self, task):
        return Observation('missing')


class MyceliumNode:
    _correlation = staticmethod(task_correlation)

    @classmethod
    def _check_correlation(cls, row, value):
        return isinstance(value, str) and value == cls._correlation(row)

    def __init__(self, journal, tokens, adapter, *, profile='node/default', clock=None,
                 pairing=None, pull_store=None, mailbox_store=None, mailbox_v2_relay=None,
                 relay_only=False):
        if pairing is not None:
            if tokens or pairing.journal is not journal:
                raise ValueError('Pairing requires its own journal and no static tokens')
            self.pairing = pairing
        elif (not tokens or any(str(peer).startswith('pair:') for peer in tokens)
                or any(not isinstance(value, str) or not re.fullmatch(r'[!-~]+', value)
                       for value in tokens.values())):
            raise ValueError('Nonempty printable ASCII bearer tokens required')
        if len(set(tokens.values())) != len(tokens):
            raise ValueError('Bearer tokens must be distinct')
        self.journal = journal
        self.tokens = dict(tokens)
        if not PROFILE.fullmatch(profile):
            raise ValueError('Invalid hosted profile')
        if journal.profile != profile:
            raise ValueError('Journal profile does not match hosted profile')
        self.adapter = adapter
        if pull_store and (not pairing or pull_store.journal is not journal):
            raise ValueError('Pull requires the same pairing journal')
        self.pull_store = pull_store
        if mailbox_store is not None and mailbox_store.journal is not journal:
            raise ValueError('Mailbox requires the same receiver journal')
        self.mailbox_store = mailbox_store
        if mailbox_v2_relay is not None and mailbox_v2_relay.journal is not journal:
            raise ValueError('MailboxRoute v2 requires the same relay journal')
        self.mailbox_v2_relay = mailbox_v2_relay
        if mailbox_v2_relay is not None and (not relay_only or pairing is None):
            raise ValueError('MailboxRoute v2 requires a dedicated paired relay')
        if relay_only and mailbox_v2_relay is None:
            raise ValueError('Relay-only node requires MailboxRoute v2')
        if relay_only and adapter is not None:
            raise ValueError('Relay-only node cannot have a native adapter')
        if relay_only and (pull_store is not None or mailbox_store is not None):
            raise ValueError('Relay-only node cannot expose task or legacy mailbox transports')
        if not relay_only and type(journal) is Journal:
            with journal.transaction() as db:
                if db.execute("SELECT 1 FROM sqlite_master WHERE name='mailbox_v2_bindings'").fetchone():
                    raise ValueError('Relay journal cannot host a native receiver')
                # Preserve the exact DDL required by delegation workers.
                if db.execute('PRAGMA application_id').fetchone()[0] == 0:
                    db.execute('PRAGMA application_id=0x4D59434E')
        self.relay_only = relay_only
        self.profile = profile
        self.clock = clock or time.time
        self.stop_event = threading.Event()

    def authenticate(self, authorization):
        if not isinstance(authorization, str) or not authorization.startswith('Bearer '):
            raise RpcError(-32050, 'Peer authentication required')
        if hasattr(self, 'pairing'):
            principal = self.pairing.authenticate(authorization[7:])
            if principal:
                return principal
            raise RpcError(-32050, 'Peer authentication required')
        token = authorization[7:].encode('utf-8')
        for peer, expected in self.tokens.items():
            if hmac.compare_digest(token, expected.encode('ascii')):
                return peer
        raise RpcError(-32050, 'Peer authentication required')

    def _task(self, row):
        result = {
            'id': row['id'],
            'contextId': row['operation_id'],
            'status': {'state': TASK_STATES[row['state']]},
            'metadata': {
                'mycelium': {
                    'operation_id': row['operation_id'],
                    'destination': row['destination'],
                    'receiver_epoch': self.journal.epoch,
                    'digest': row['digest'],
                    'attempt': row['attempt'],
                    'attempt_id': row['attempt_id'],
                    'generation': row['generation'],
                    'dispatch_state': row['dispatch_state'],
                    'dispatch_proof': row['dispatch_proof'],
                    'retry_disposition': row['retry_disposition'],
                    'native_ref': row['native_ref'],
                    'native_identity': row['native_identity'],
                    'correlation': self._correlation(row),
                    'descriptor_digest': row['descriptor_digest'],
                    'cancel_disposition': row['cancel_disposition'],
                    'state': row['state'],
                    'failure': row['failure'],
                }
            },
        }
        if row['result'] is not None:
            result['artifacts'] = [{'artifactId': row['id'], 'parts': [{'text': row['result']}]}]
        return result

    def rpc(self, peer, method, params):
        if method in ('MailboxPutV2', 'MailboxPollV2', 'MailboxAckV2'):
            if self.mailbox_v2_relay is None:
                raise RpcError(-32601, 'MailboxRoute v2 is not enabled')
            return self._mailbox_v2_rpc(peer, method, params)
        if method in ('MailboxPut', 'MailboxPoll', 'MailboxAck'):
            if self.mailbox_store is None:
                raise RpcError(-32601, 'Mailbox transport is not enabled')
            return self._mailbox_rpc(peer, method, params)
        if self.relay_only:
            raise RpcError(-32601, 'Relay-only node does not expose native task methods')
        if method in ('Pull', 'Finish', 'PullStatus'):
            if self.pull_store is None:
                raise RpcError(-32601, 'Pull transport is not enabled')
            try:
                if method == 'Pull' and not params:
                    return self.pull_store.pull(peer)
                if method == 'PullStatus' and set(params) == {'operation_id'}:
                    return self.pull_store.status(peer, params['operation_id'])
                required = {'operation_id', 'task_id', 'digest', 'destination', 'receiver_epoch', 'state'}
                if method == 'Finish' and required <= params.keys() <= required | {'result', 'failure'}:
                    return self.pull_store.finish(peer, **params)
                raise RpcError(-32602, 'Invalid pull parameters')
            except RpcError:
                raise
            except (ValueError, TypeError, RecursionError, OverflowError):
                raise RpcError(-32602, 'Invalid pull parameters') from None
        if hasattr(self, 'pairing') and peer.startswith('pair:'):
            with self.journal.transaction() as connection:
                if connection.execute("SELECT 1 FROM pairings WHERE pairing_id=? AND capabilities=?",
                                      (peer[5:], '["pull","status.read"]')).fetchone():
                    raise RpcError(-32050, 'Direct methods are disabled for pull connections')
        if method == 'SendMessage':
            envelope = parse_envelope(params)
            if envelope['destination'] != self.profile:
                raise RpcError(-32602, 'Destination is not hosted here')
            row = self.journal.accept(peer, envelope, self.clock())
            return {'task': self._task(row)}
        if method == 'FindReceipt':
            probe = isinstance(params, dict) and params.get('mode') == 'consult-v1'
            keys = {'operation_id', 'receiver_epoch'} | ({'mode'} if probe else set())
            if isinstance(params, dict) and 'correlation' in params:
                keys.add('correlation')
            if (not isinstance(params, dict) or set(params) != keys
                    or not valid_id(params['operation_id'])):
                raise RpcError(-32602, 'Operation ID and receiver epoch required')
            if params['receiver_epoch'] != self.journal.epoch:
                raise RpcError(-32009, 'Receiver epoch changed')
            row = self.journal.find_receipt(peer, params['operation_id'], consult_probe=probe)
            if probe and row is None:
                return dict(params, missing=True, destination=self.profile)
            if row is None:
                raise RpcError(-32001, 'Task not found')
            if 'correlation' in params and not self._check_correlation(row, params['correlation']):
                raise RpcError(-32009, 'Correlation mismatch')
            return self._task(row)
        if method not in ('GetTask', 'CancelTask'):
            raise RpcError(-32601, 'Unsupported method')
        task_id = params.get('id')
        if set(params) not in ({'id'}, {'id', 'correlation'}) or not isinstance(task_id, str):
            raise RpcError(-32602, 'Task id required')
        try:
            if str(UUID(task_id)) != task_id:
                raise ValueError
        except ValueError:
            raise RpcError(-32602, 'Invalid task id') from None
        if method == 'GetTask':
            row = self.journal.lookup(peer, task_id)
            if row is None:
                raise RpcError(-32001, 'Task not found')
            if 'correlation' in params and not self._check_correlation(row, params['correlation']):
                raise RpcError(-32009, 'Correlation mismatch')
            return self._task(row)
        correlation = params.get('correlation')
        if 'correlation' in params and not isinstance(correlation, str):
            raise RpcError(-32009, 'Correlation mismatch')
        row = self.journal.cancel(peer, task_id, correlation=correlation,
                                  can_cancel_native=callable(getattr(self.adapter, 'cancel', None)))
        if row is None:
            raise RpcError(-32001, 'Task not found')
        return self._task(row)

    def _mailbox_rpc(self, peer, method, params):
        if not isinstance(params, dict):
            raise RpcError(-32602, 'Invalid mailbox parameters')
        try:
            if method == 'MailboxPut':
                required = {'recipient', 'operation_id', 'ciphertext', 'expires_at', 'envelope_version'}
                if set(params) != required:
                    raise RpcError(-32602, 'Invalid mailbox put parameters')
                ciphertext = self._decode_mailbox_bytes(params['ciphertext'])
                return self.mailbox_store.put(
                    peer, params['recipient'], params['operation_id'], ciphertext,
                    params['expires_at'], params['envelope_version'])
            if method == 'MailboxPoll':
                if set(params) != {'sender'}:
                    raise RpcError(-32602, 'Invalid mailbox poll parameters')
                result = self.mailbox_store.poll(params['sender'], peer)
                return self._encode_mailbox_result(result)
            required = {'sender', 'operation_id', 'delivery_receipt'}
            optional = {'mailbox_id', 'envelope_digest'}
            if method == 'MailboxAck' and not (required <= params.keys() <= required | optional):
                raise RpcError(-32602, 'Invalid mailbox ack parameters')
            return self.mailbox_store.ack(
                params['sender'], peer, params['operation_id'], params['delivery_receipt'],
                **{key: params[key] for key in optional if key in params})
        except RpcError:
            raise
        except (ValueError, TypeError, binascii.Error, OverflowError):
            raise RpcError(-32602, 'Invalid mailbox parameters') from None

    def _mailbox_v2_rpc(self, peer, method, params):
        if not isinstance(params, dict):
            raise RpcError(-32602, 'Invalid mailbox v2 parameters')
        try:
            if method == 'MailboxPutV2':
                required = {'binding_id', 'operation_id', 'ciphertext', 'expires_at', 'envelope_version'}
                if set(params) != required:
                    raise RpcError(-32602, 'Invalid mailbox v2 put parameters')
                data = self._decode_mailbox_bytes(params['ciphertext'])
                if base64.b64encode(data).decode('ascii') != params['ciphertext']:
                    raise ValueError('Invalid base64')
                return self.mailbox_v2_relay.put(
                    peer, params['binding_id'], params['operation_id'],
                    data, params['expires_at'],
                    params['envelope_version'])
            if method == 'MailboxPollV2':
                if set(params) != {'binding_id'}:
                    raise RpcError(-32602, 'Invalid mailbox v2 poll parameters')
                return self._encode_mailbox_result(
                    self.mailbox_v2_relay.poll(peer, params['binding_id']))
            required = {'binding_id', 'mailbox_id', 'operation_id', 'delivery_receipt', 'envelope_digest'}
            if set(params) != required:
                raise RpcError(-32602, 'Invalid mailbox v2 ack parameters')
            if not all(isinstance(value, str) for value in params.values()):
                raise RpcError(-32602, 'Invalid mailbox v2 ack identity')
            return self.mailbox_v2_relay.ack(
                peer, params['binding_id'], params['mailbox_id'], params['operation_id'],
                params['delivery_receipt'], params['envelope_digest'])
        except RpcError:
            raise
        except (ValueError, TypeError, binascii.Error, OverflowError):
            raise RpcError(-32602, 'Invalid mailbox v2 parameters') from None

    @staticmethod
    def _decode_mailbox_bytes(value):
        if not isinstance(value, str) or not value:
            raise ValueError('Mailbox ciphertext must be base64 text')
        return base64.b64decode(value.encode('ascii'), validate=True)

    @staticmethod
    def _encode_mailbox_result(result):
        if result is None:
            return None
        result = dict(result)
        if 'ciphertext' in result:
            result['ciphertext'] = base64.b64encode(result['ciphertext']).decode('ascii')
        return result

    def dispatch_once(self):
        if self.relay_only:
            return 0
        with self.journal.dispatch_owner() as owned:
            return self._dispatch_owned() if owned else 0

    def _dispatch_owned(self):
        launched = 0
        candidates = self.journal.candidates()
        retain = getattr(self.adapter, 'retain_observations', None)
        active_attempts = {row['attempt_id'] for row in candidates if row['attempt_id']}
        if callable(retain):
            retain(active_attempts)

        def forget(attempt_id):
            if attempt_id in active_attempts:
                active_attempts.remove(attempt_id)
                if callable(retain):
                    retain(active_attempts)

        for row in candidates:
            if self.stop_event.is_set():
                break
            if row['state'] == 'cancel_pending':
                observed = self._bounded_observe(row)
                if self._record(row, observed):
                    if observed.state in ('completed', 'provider_failed'):
                        self.journal.cancel_unknown(row['id'], row['attempt_id'], 'unknown')
                    forget(row['attempt_id'])
                    continue
                try:
                    confirmed = self.adapter.cancel(row)
                except (AttributeError, OSError, TimeoutError):
                    confirmed = None
                if confirmed is True:
                    self.journal.confirm_cancel(row['id'], row['attempt_id'])
                    forget(row['attempt_id'])
                elif confirmed is False or confirmed is None:
                    self.journal.cancel_unknown(row['id'], row['attempt_id'],
                                                'unsupported' if confirmed is False else 'unknown')
                    forget(row['attempt_id'])
                continue
            lost = False
            if row['state'] == 'working':
                if row['dispatch_proof'] == 'legacy:v2':
                    continue
                observed = self._bounded_observe(row)
                if self._record(row, observed):
                    forget(row['attempt_id'])
                    continue
                lost = observed.state in ('missing', 'unknown')
                if not lost and self.clock() < row['attempt_deadline']:
                    continue
                if observed.state == 'deferred' and self.clock() >= row['attempt_deadline']:
                    self.journal.record_deferred(row['id'], row['attempt_id'],
                                                operation_id=row['operation_id'],
                                                native_ref=observed.native_ref,
                                                native_identity=observed.native_identity,
                                                payload_digest=observed.payload_digest or row['digest'],
                                                generation=observed.generation if observed.generation is not None
                                                else row['generation'])
                    forget(row['attempt_id'])
                    continue
            claimed = self.journal.claim(row['id'], row['attempt_id'], self.clock(), lost=lost,
                                         observation_version=row['observation_version'])
            if claimed is None:
                if row['attempt_deadline'] is not None and self.clock() >= row['attempt_deadline']:
                    forget(row['attempt_id'])
                continue
            forget(row['attempt_id'])
            if not self.journal.authorize_start(claimed['id'], claimed['attempt_id']):
                continue
            self._record(claimed, self._invoke(self.adapter.start, claimed))
            launched += 1
        return launched

    def _bounded_observe(self, task):
        result = []
        finished = threading.Event()

        def observe():
            try:
                result.append(self._invoke(self.adapter.observe, task))
            finally:
                finished.set()

        thread = threading.Thread(target=observe, daemon=True)
        thread.start()
        finished.wait(5)
        return result[0] if result else Observation('unknown')

    @staticmethod
    def _invoke(action, task):
        try:
            observation = action(task)
        except (OSError, TimeoutError):
            return Observation('unknown')
        if not isinstance(observation, Observation):
            raise TypeError('Expected an adapter observation')
        if observation.state in ('running', 'completed', 'provider_failed') and not observation.native_ref:
            raise ValueError('A correlated native reference is required')
        if observation.state not in ('running', 'completed', 'provider_failed', 'missing', 'unknown',
                                    'deferred', 'not_started', 'pre_dispatch_failed'):
            raise ValueError('Unsupported adapter observation')
        return observation

    def _record(self, task, observation):
        native_identity = observation.native_identity or observation.native_ref
        payload_digest = observation.payload_digest or task['digest']
        generation = observation.generation if observation.generation is not None else task['generation']
        callback = {
            'operation_id': task['operation_id'],
            'native_identity': native_identity,
            'payload_digest': payload_digest,
            'generation': generation,
        }
        if observation.state == 'provider_failed':
            if task['state'] in ('cancel_pending', 'canceled'):
                return self.journal.record_late_result(task['id'], task['attempt_id'],
                                                      observation.result or 'provider_failed',
                                                      observation.native_ref, **callback)
            return self.journal.provider_failed(task['id'], task['attempt_id'], observation.native_ref,
                                                dispatch_proof=observation.dispatch_proof, **callback)
        if observation.state == 'completed':
            result = observation.result
            if not isinstance(result, str) or not 0 < len(result.encode('utf-8')) <= MAX_TEXT_BYTES:
                raise ValueError('Invalid adapter result')
            if task['state'] in ('cancel_pending', 'canceled'):
                return self.journal.record_late_result(task['id'], task['attempt_id'], result,
                                                      observation.native_ref, **callback)
            return self.journal.complete(task['id'], task['attempt_id'], result,
                                         observation.native_ref, **callback)
        if observation.state == 'running':
            self.journal.record_native(task['id'], task['attempt_id'], observation.native_ref, **callback)
        elif observation.state in ('not_started', 'pre_dispatch_failed'):
            if observation.dispatch_proof and observation.retry_disposition == 'auto_safe':
                return self.journal.pre_dispatch_retry(task['id'], task['attempt_id'],
                                                       observation.dispatch_proof, **callback)
            return self.journal.record_unknown(task['id'], task['attempt_id'], **callback)
        elif observation.state == 'deferred':
            self.journal.record_deferred(task['id'], task['attempt_id'], native_ref=observation.native_ref, **callback)
            return False
        elif observation.state == 'unknown':
            return self.journal.record_unknown(task['id'], task['attempt_id'],
                                               native_ref=observation.native_ref,
                                               **callback)
        return False

    def run(self, interval=0.25):
        while not self.stop_event.is_set():
            if self.relay_only:
                try:
                    self.mailbox_v2_relay.cleanup()
                except sqlite3.OperationalError as error:
                    if getattr(error, 'sqlite_errorcode', 0) & 255 not in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
                        raise
                self.stop_event.wait(5)
                continue
            self.dispatch_once()
            self.stop_event.wait(interval)

    def close(self):
        self.stop_event.set()


def make_server(node, port=0, *, enrollment=None, tls=None, host='127.0.0.1'):
    if enrollment is not None:
        if tls is None or getattr(node, 'pairing', None) is not enrollment.store:
            raise ValueError('Enrollment requires TLS and the paired journal')
    elif host != '127.0.0.1' or hasattr(node, 'pairing'):
        raise ValueError('Only paired TLS nodes support network ingress')

    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(4)

        def log_message(self, *_):
            pass

        def reply(self, body, status=200):
            payload = json.dumps(body, separators=(',', ':')).encode('utf-8')
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(payload)))
            if self.close_connection:
                self.send_header('Connection', 'close')
            self.end_headers()
            try:
                self.wfile.write(payload)
            except OSError:
                self.close_connection = True

        def do_GET(self):
            if enrollment is not None:
                return self.reply({}, 404)
            if self.path != '/.well-known/agent-card.json':
                return self.reply({}, 404)
            return self.reply({
                'name': f'MYCELIUM {node.profile}',
                'description': 'Isolated MYCELIUM candidate for one hosted profile',
                'version': '0.1.0',
                'supportedInterfaces': [{'url': f'http://{self.server.server_address[0]}:{self.server.server_port}/rpc',
                                         'protocolBinding': 'JSONRPC', 'protocolVersion': '1.0'}],
                'capabilities': {'streaming': False, 'pushNotifications': False},
                'defaultInputModes': ['text/plain'], 'defaultOutputModes': ['text/plain'],
                'skills': [{'id': 'consult', 'name': 'Consult', 'description': 'MYCELIUM text consultation',
                            'tags': ['text', 'mesh']}],
                'securitySchemes': {'bearer': {'httpAuthSecurityScheme': {'scheme': 'Bearer'}}},
                'securityRequirements': [{'schemes': {'bearer': {}}}],
            })

        def do_POST(self):
            request_id = None
            try:
                authority = enrollment.authority if enrollment else f'127.0.0.1:{self.server.server_port}'
                if (self.headers.get_all('Host') != [authority]
                        or 'Origin' in self.headers or 'Sec-Fetch-Site' in self.headers):
                    raise RpcError(-32050, 'Invalid origin')
                if enrollment and self.path != '/rpc':
                    return enrollment.handle(self)
                if (self.path != '/rpc' or self.headers.get_content_type() != 'application/json'
                        or self.headers.get_all('A2A-Version') != [A2A_VERSION]):
                    raise RpcError(-32602, 'Expected A2A 1.0 JSON-RPC at /rpc')
                lengths = self.headers.get_all('Content-Length', [])
                if (len(lengths) != 1 or not re.fullmatch(r'[0-9]{1,5}', lengths[0])
                        or not 0 < int(lengths[0]) <= MAX_ENVELOPE_BYTES or 'Transfer-Encoding' in self.headers):
                    raise RpcError(-32600, 'Invalid body length')
                length = int(lengths[0])
                payload = self.rfile.read(length)
                if len(payload) != length:
                    raise RpcError(-32600, 'Incomplete body')
                # Consume the bounded frame before rejection: closing with unread
                # TLS records can reset the connection and discard the RPC error.
                authorizations = self.headers.get_all('Authorization', [])
                peer = node.authenticate(authorizations[0] if len(authorizations) == 1 else None)
                try:
                    request = json.loads(payload.decode('utf-8'))
                except (ValueError, RecursionError):
                    raise RpcError(-32700, 'Invalid JSON') from None
                if (not isinstance(request, dict) or request.get('jsonrpc') != '2.0'
                        or type(request.get('id')) not in (int, str)
                        or not isinstance(request.get('method'), str)
                        or not isinstance(request.get('params'), dict)):
                    raise RpcError(-32600, 'Invalid JSON-RPC request')
                request_id = request['id']
                result = node.rpc(peer, request['method'], request['params'])
                return self.reply({'jsonrpc': '2.0', 'id': request_id, 'result': result})
            except RpcError as error:
                if error.code == -32050 and error.args == ('Peer authentication required',):
                    self.close_connection = True
                return self.reply({'jsonrpc': '2.0', 'id': request_id,
                                   'error': {'code': error.code, 'message': str(error)}}, 200)
            except OSError:
                self.close_connection = True

    class Server(ThreadingHTTPServer):
        address_family = socket.AF_INET6 if ':' in host else socket.AF_INET
        daemon_threads = True

        def finish_request(self, request, client_address):
            if tls is None:
                return super().finish_request(request, client_address)
            request.settimeout(4)
            try:
                with tls.wrap_socket(request, server_side=True) as channel:
                    super().finish_request(channel, client_address)
            except OSError:
                pass

    return Server((host, port), Handler)
