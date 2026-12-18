"""Direct HTTPS enrollment and durable, idempotent client recovery."""

import hashlib
import http.client
import json
import secrets
import ssl

import mycelium_credentials as credentials
from mycelium_pairing import validate_endpoint
from mycelium_transport import RpcClient

PAIR_PATH = '/v1/mycelium/pair'
STATUS = '/v1/mycelium/status'
MAX_BODY = 16384


class EnrollmentService:
    def __init__(self, store, endpoint, fingerprint):
        self.store = store
        self.endpoint = endpoint
        self.authority = validate_endpoint(endpoint).netloc
        self.fingerprint = fingerprint

    def accept(self, data):
        if not isinstance(data, dict) or set(data) != {
                'invite', 'secret', 'peer_id', 'verifier', 'requested_capabilities'}:
            raise ValueError('Invalid payload')
        invite = data['invite']
        if (invite['endpoint'] != self.endpoint or invite['endpoint_fingerprint'] != self.fingerprint
                or not isinstance(data['requested_capabilities'], list)):
            raise ValueError('Invalid invitation')
        return self.store.accept(**data)

    def handle(self, request):
        try:
            headers = request.headers
            lengths = headers.get_all('Content-Length', [])
            if len(lengths) != 1 or 'Transfer-Encoding' in headers or not lengths[0].isdigit():
                raise ValueError
            size = int(lengths[0])
            if request.path == STATUS and size == 0:
                auth = headers.get_all('Authorization', [])
                if len(auth) != 1 or not auth[0].startswith('Bearer '):
                    raise ValueError
                result = self.store.status(auth[0][7:])
            elif (request.path == PAIR_PATH and 0 < size <= MAX_BODY
                  and headers.get_content_type() == 'application/json'):
                raw = request.rfile.read(size)
                if len(raw) != size:
                    raise ValueError
                result = self.accept(json.loads(raw.decode()))
            else:
                raise ValueError
        except (ValueError, KeyError, TypeError, RecursionError, AttributeError, OverflowError):
            return request.reply({'error': 'Enrollment rejected'}, 400)
        request.reply(result)


def _exchange(record, ca_file, *, status=False):
    invite = record['invite']
    parts = validate_endpoint(invite['endpoint'])
    conn = http.client.HTTPSConnection(parts.hostname, parts.port, timeout=8,
                                       context=ssl.create_default_context(cafile=ca_file))
    try:
        conn.connect()
        der = conn.sock.getpeercert(binary_form=True)
        if 'sha256:' + hashlib.sha256(der).hexdigest() != invite['endpoint_fingerprint']:
            raise ssl.SSLError('Certificate fingerprint mismatch')
        if status:
            conn.request('POST', STATUS, b'', {'Authorization': 'Bearer ' + record['token']})
        else:
            body = {k: record[k] for k in ('invite', 'peer_id', 'secret', 'requested_capabilities')}
            body['verifier'] = hashlib.sha256(record['token'].encode('ascii')).hexdigest()
            conn.request('POST', PAIR_PATH, json.dumps(body).encode(), {'Content-Type': 'application/json'})
        with conn.getresponse() as response:
            if response.status == 400:
                raise PermissionError('Pairing rejected')
            if response.status != 200 or response.headers.get_content_type() != 'application/json':
                raise ValueError('Unexpected response')
            data = response.read(MAX_BODY + 1)
            if response.length:
                raise http.client.IncompleteRead(data, response.length)
            if len(data) > MAX_BODY or response.headers.get_all('Content-Length') != [str(len(data))]:
                raise ValueError('Invalid receipt length')
            receipt = json.loads(data)
        expected = {key: invite[key] for key in ('profile', 'pairing_id', 'receiver_epoch')}
        expected.update(principal='pair:' + invite['pairing_id'], state='paired',
                        capabilities=record['requested_capabilities'])
        if receipt != expected:
            raise ValueError('Receipt does not match local grants')
        return receipt
    finally:
        conn.close()


def connect(path, invite, secret, peer_id, grants, *, ca_file=None):
    """Persist local consent and bearer before any network I/O."""
    validate_endpoint(invite['endpoint'])
    selected = sorted(set(grants))
    if 'status.read' not in selected or not set(selected).issubset(invite['capabilities']):
        raise ValueError('Check local grants')
    request = dict(invite=invite, peer_id=peer_id, requested_capabilities=selected)
    try:
        credentials.save(path, dict(request, secret=secret, token=secrets.token_urlsafe(32)))
    except FileExistsError:
        stored = credentials.load(path)
        if any(stored[key] != value for key, value in request.items()):
            raise ValueError('Use a separate record for a different pairing') from None
        if 'receipt' not in stored and stored['secret'] != secret:
            try:
                receipt = _exchange(stored, ca_file, status=True)
            except PermissionError:
                stored['secret'] = secret
            else:
                del stored['secret']
                stored['receipt'] = receipt
            credentials.save(path, stored, replace=True)
    return resume(path, ca_file=ca_file)


def resume(path, *, ca_file=None):
    record = credentials.load(path)
    if 'receipt' in record:
        return _exchange(record, ca_file, status=True)
    try:
        receipt = _exchange(record, ca_file)
    except ssl.SSLError:
        raise
    except (OSError, http.client.HTTPException):
        # The receiver may already have committed, even after the invite expires.
        receipt = _exchange(record, ca_file, status=True)
    del record['secret']
    record['receipt'] = receipt
    credentials.save(path, record, replace=True)
    return receipt


def rpc_client(path, *, ca_file=None):
    record = credentials.load(path)
    if 'receipt' not in record:
        raise ValueError('Pairing pending')
    invite = record['invite']
    parts = validate_endpoint(invite['endpoint'])
    return RpcClient('https://' + parts.netloc + '/rpc', record['token'], ca_file=ca_file,
                     fingerprint=invite['endpoint_fingerprint'])
