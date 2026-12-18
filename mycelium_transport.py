import hashlib
import http.client
import json
import math
import queue
import re
import socket
import ssl
import threading
import time
from urllib.parse import urlsplit
from uuid import uuid4

from mycelium_protocol import A2A_VERSION, MAX_ENVELOPE_BYTES, MAX_TEXT_BYTES, RpcError


MAX_RESPONSE_BYTES = 4 * 1024 * 1024


class TransportError(OSError):
    pass


class ThrottledError(TransportError):
    def __init__(self, retry_after=None):
        super().__init__('RPC endpoint rate limited')
        self.retry_after = retry_after


class RpcClient:
    def __init__(self, url, token, *, ca_file=None, timeout=4, response_limit=6 * MAX_TEXT_BYTES + 4096,
                 fingerprint=None):
        parts = urlsplit(url)
        if (not parts.hostname or parts.username is not None or parts.password is not None
                or parts.query or parts.fragment or any(ord(char) <= 32 or ord(char) >= 127 for char in url)
                or (parts.scheme != 'https' and (parts.scheme != 'http' or parts.hostname != '127.0.0.1'))):
            raise ValueError('Expected fixed HTTPS URL or numeric IPv4 loopback HTTP URL')
        if not isinstance(token, str) or not re.fullmatch(r'[!-~]+', token):
            raise ValueError('Expected a nonempty ASCII bearer token')
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError('Expected a positive finite timeout')
        if type(response_limit) is not int or not 0 < response_limit <= MAX_RESPONSE_BYTES:
            raise ValueError('Expected a bounded positive response limit')
        self.host = parts.hostname
        self.port = parts.port
        self.path = parts.path or '/'
        self._url = url
        self._token = token
        self.timeout = timeout
        if parts.scheme == 'https':
            if ca_file is None:
                self.tls = ssl.create_default_context()
                self._trust_id = 'system-https'
            else:
                with open(ca_file, 'rb') as cert_file:
                    ca_data = cert_file.read()
                try:
                    ca_text = ca_data.decode('ascii')
                except UnicodeDecodeError as error:
                    raise ValueError('CA file must contain PEM text') from error
                self.tls = ssl.create_default_context(cadata=ca_text)
                self._trust_id = 'pinned-ca-sha256:' + hashlib.sha256(ca_data).hexdigest()
        else:
            self.tls = None
            self._trust_id = 'loopback-http'
        if fingerprint is not None:
            if self.tls is None or not re.fullmatch('sha256:[0-9a-f]{64}', fingerprint):
                raise ValueError('Expected TLS certificate fingerprint')
            self._trust_id += ':' + fingerprint
        self.fingerprint = fingerprint
        self.response_limit = response_limit
        self._active_exchanges = threading.BoundedSemaphore(4)

    @property
    def url(self):
        return self._url

    @property
    def trust_id(self):
        return self._trust_id

    @property
    def token(self):
        return self._token

    def call(self, method, params, *, deadline=None, before_post=None):
        if deadline is not None and time.monotonic() >= deadline:
            raise TransportError('RPC deadline exceeded before start')
        if not self._active_exchanges.acquire(blocking=False):
            raise TransportError('RPC exchange capacity exhausted')
        result = queue.Queue(maxsize=1)
        canceled = threading.Event()
        connected = []

        def exchange():
            try:
                result.put((True, self._call(method, params, canceled, connected,
                                             deadline=deadline, before_post=before_post)))
            except Exception as error:
                result.put((False, error))
            finally:
                self._active_exchanges.release()

        try:
            threading.Thread(target=exchange, daemon=True).start()
        except RuntimeError as error:
            self._active_exchanges.release()
            raise TransportError('Unable to start RPC exchange') from error
        try:
            wait = self.timeout if deadline is None else min(self.timeout, max(0, deadline - time.monotonic()))
            ok, value = result.get(timeout=wait)
        except queue.Empty as error:
            canceled.set()
            if connected:
                try:
                    connected[0].shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            raise TransportError('RPC deadline exceeded') from error
        if ok:
            return value
        raise value

    def _call(self, method, params, canceled, connected, *, deadline=None, before_post=None):
        request_id = str(uuid4())
        payload = json.dumps({'jsonrpc': '2.0', 'id': request_id, 'method': method, 'params': params},
                             ensure_ascii=False, allow_nan=False, separators=(',', ':')).encode('utf-8')
        if len(payload) > MAX_ENVELOPE_BYTES:
            raise ValueError('Request exceeds the profile limit')
        if deadline is not None and deadline <= time.monotonic():
            raise TransportError('RPC deadline exceeded before connect')
        timeout = self.timeout if deadline is None else min(self.timeout, max(.001, deadline - time.monotonic()))
        options = {'timeout': timeout}
        if self.tls is not None:
            connection = http.client.HTTPSConnection(self.host, self.port, context=self.tls, **options)
        else:
            connection = http.client.HTTPConnection(self.host, self.port, **options)
        try:
            connection.connect()
            connected.append(connection.sock)
            if self.fingerprint is not None:
                der = connection.sock.getpeercert(binary_form=True)
                if 'sha256:' + hashlib.sha256(der).hexdigest() != self.fingerprint:
                    raise TransportError('TLS certificate changed')
            if canceled.is_set():
                raise TransportError('RPC deadline exceeded before request')
            if deadline is not None and time.monotonic() >= deadline:
                raise TransportError('RPC deadline exceeded before request')
            if before_post is not None and not before_post():
                raise TransportError('RPC claim no longer valid')
            if canceled.is_set():
                raise TransportError('RPC deadline exceeded before request')
            if deadline is not None and time.monotonic() >= deadline:
                raise TransportError('RPC deadline exceeded before request')
            if canceled.is_set():
                raise TransportError('RPC deadline exceeded before request')
            connection.request('POST', self.path, payload, {'A2A-Version': A2A_VERSION,
                               'Content-Type': 'application/json', 'Authorization': 'Bearer ' + self.token})
            with connection.getresponse() as response:
                if 300 <= response.status < 400:
                    raise TransportError('Redirect refused')
                if response.status == 429:
                    retry_after = response.headers.get('Retry-After')
                    try:
                        retry_after = float(retry_after) if retry_after is not None else None
                    except ValueError:
                        retry_after = None
                    if retry_after is not None and (not math.isfinite(retry_after) or retry_after < 0):
                        retry_after = None
                    raise ThrottledError(retry_after)
                if response.status >= 500:
                    raise TransportError(f'RPC endpoint unavailable (HTTP {response.status})')
                if response.headers.get_content_type() not in ('application/json', 'application/a2a+json'):
                    raise TransportError('Expected a JSON response')
                status = response.status
                lengths = response.headers.get_all('Content-Length') or []
                if len(lengths) > 1 or (lengths and not re.fullmatch(r'[0-9]+', lengths[0].strip())):
                    raise TransportError('Invalid response length')
                length_text = lengths[0].strip() if lengths else None
                if length_text is not None and len(length_text) > len(str(self.response_limit)):
                    raise TransportError('Response length exceeds the configured limit')
                expected_length = int(length_text) if length_text is not None else None
                if expected_length is not None and expected_length > self.response_limit:
                    raise TransportError('Response exceeds the configured limit')
                body = response.read(self.response_limit + 1)
        except TransportError:
            raise
        except (OSError, http.client.HTTPException) as error:
            raise TransportError('RPC exchange failed') from error
        finally:
            connection.close()
        if len(body) > self.response_limit:
            raise TransportError('Response exceeds the configured limit')
        if expected_length is not None and len(body) != expected_length:
            raise TransportError('Incomplete response body')
        try:
            packet = json.loads(body)
        except (ValueError, RecursionError) as error:
            raise TransportError('Invalid JSON response') from error
        peer_auth_error = (
            isinstance(packet, dict)
            and status == 200
            and packet.get('jsonrpc') == '2.0'
            and 'id' in packet
            and packet['id'] is None
            and 'result' not in packet
            and isinstance(packet.get('error'), dict)
            and packet['error'].get('code') == -32050
            and packet['error'].get('message') == 'Peer authentication required'
        )
        if (not isinstance(packet, dict) or packet.get('jsonrpc') != '2.0'
                or ('result' in packet) == ('error' in packet)
                or (packet.get('id') != request_id and not peer_auth_error)):
            raise TransportError('Invalid or uncorrelated RPC response')
        if 'error' in packet:
            error = packet['error']
            if not isinstance(error, dict) or type(error.get('code')) is not int or not isinstance(error.get('message'), str):
                raise TransportError('Invalid RPC error')
            raise RpcError(error['code'], error['message'])
        if not 200 <= status < 300:
            raise TransportError(f'Unexpected HTTP status {status}')
        return packet['result']
