"""Internal S3e transport snapshot for an enrolled consultation pair."""

import hashlib
import hmac
import math
import os
import re
import ssl
import threading
from dataclasses import dataclass, field
from pathlib import Path

import mycelium_credentials as credentials
from mycelium_pairing import _pairing_id, validate_endpoint
from mycelium_protocol import EPOCH, MAX_ENVELOPE_BYTES, MAX_TEXT_BYTES, PROFILE, canonical_json
from mycelium_store import CAPABILITIES
from mycelium_transport import RpcClient, TransportError


_REQUIRED_GRANTS = frozenset({'consult', 'status.read'})
_GROUP_GRANT = 'group.consult'
_TIMEOUT = 4
_RESPONSE_LIMIT = 6 * MAX_TEXT_BYTES + 4096
_MAX_EXCHANGES = 4


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _tls_context(ca_data):
    try:
        ca_text = ca_data.decode('ascii')
        if not ca_text.strip():
            raise ValueError
        return ssl.create_default_context(cadata=ca_text)
    except (ValueError, ssl.SSLError):
        raise ValueError('S3e requires a valid PEM CA file') from None


class _PinnedRpcClient(RpcClient):
    def __init__(self, snapshot):
        self.host = snapshot._host
        self.port = snapshot._port
        self.path = '/rpc'
        self._url = snapshot._url
        self._token = snapshot._token
        self.tls = _tls_context(snapshot._ca_data)
        self.fingerprint = snapshot._pin
        self._trust_id = snapshot._trust_id
        self.timeout, self.response_limit = snapshot._limits
        self._active_exchanges = snapshot._limiter


@dataclass(frozen=True, slots=True, init=False, eq=False)
class S3eRouteSnapshot:
    """Use from_pair to capture local enrollment; remote access is checked on RPC."""

    pairing_id: str
    profile: str
    epoch: str
    _host: str = field(repr=False)
    _port: int | None = field(repr=False)
    _url: str = field(repr=False)
    _token: str = field(repr=False)
    _ca_data: bytes = field(repr=False)
    _pin: str = field(repr=False)
    _trust_id: str = field(repr=False)
    _limits: tuple[int, int] = field(repr=False)
    _limiter: threading.BoundedSemaphore = field(repr=False)
    _manifest: bytes = field(repr=False)

    def __init__(self):
        raise TypeError('Use S3eRouteSnapshot.from_pair')

    @classmethod
    def from_pair(cls, path, *, ca_file, group=False):
        if ca_file is None:
            raise ValueError('S3e requires an explicit CA file')
        path = Path(path).absolute()
        record = credentials.load(path)
        invite = record.get('invite')
        receipt = record.get('receipt')
        if not isinstance(invite, dict) or not isinstance(receipt, dict) or 'secret' in record:
            raise ValueError('S3e requires a completed pairing record')

        pairing_id = _pairing_id(invite.get('pairing_id'))
        profile = invite.get('profile')
        epoch = invite.get('receiver_epoch')
        token = record.get('token')
        pin = invite.get('endpoint_fingerprint')
        if (not isinstance(profile, str) or not PROFILE.fullmatch(profile)
                or not isinstance(epoch, str) or not EPOCH.fullmatch(epoch)
                or not isinstance(token, str) or not re.fullmatch(r'[A-Za-z0-9_-]{43}', token)
                or not isinstance(pin, str) or not re.fullmatch(r'sha256:[0-9a-f]{64}', pin)):
            raise ValueError('Invalid S3e pairing identity or TLS pin')

        grants = record.get('requested_capabilities')
        offered = invite.get('capabilities')
        if (not isinstance(grants, list) or not isinstance(offered, list)
                or any(not isinstance(grant, str) or grant not in CAPABILITIES for grant in grants + offered)
                or grants != sorted(set(grants)) or not _REQUIRED_GRANTS.issubset(grants)
                or not set(grants).issubset(offered)
                or (group and _GROUP_GRANT not in grants)
                or receipt != dict(state='paired', pairing_id=pairing_id, principal='pair:' + pairing_id,
                                   profile=profile, receiver_epoch=epoch, capabilities=grants)):
            raise ValueError('S3e requires matching consult and status.read grants')

        parts = validate_endpoint(invite.get('endpoint'))
        url = f'https://{parts.netloc}/rpc'
        ca_data = Path(ca_file).read_bytes()
        _tls_context(ca_data)
        trust_id = f'pinned-ca-sha256:{_digest(ca_data)}:{pin}'
        credential_id = os.path.normcase(os.path.abspath(path))
        limits = (_TIMEOUT, _RESPONSE_LIMIT)
        manifest = canonical_json([
            'mycelium-s3e-route-v1', url, trust_id, credential_id,
            _digest(canonical_json(record).encode('ascii')), _digest(token.encode('ascii')),
            pairing_id, profile, epoch, limits, MAX_ENVELOPE_BYTES, _MAX_EXCHANGES,
        ]).encode('ascii')

        snapshot = object.__new__(cls)
        for name, value in dict(pairing_id=pairing_id, profile=profile, epoch=epoch,
                                _host=parts.hostname, _port=parts.port, _url=url, _token=token,
                                _ca_data=ca_data, _pin=pin, _trust_id=trust_id, _limits=limits,
                                _limiter=threading.BoundedSemaphore(_MAX_EXCHANGES), _manifest=manifest).items():
            object.__setattr__(snapshot, name, value)
        return snapshot

    def binding(self, salt):
        return hmac.new(salt, self._manifest, hashlib.sha256).hexdigest()

    def call(self, method, params, *, deadline, before_post):
        if method in ('SendMessage', 'GroupCheck') and not callable(before_post):
            raise ValueError(f'{method} requires a pre-POST guard')
        if method == 'ClockSample':
            if not isinstance(params, dict) or params:
                raise ValueError('ClockSample requires empty params')
            params = {}
        result = _PinnedRpcClient(self).call(method, params, deadline=deadline, before_post=before_post)
        if method == 'GroupCheck' and (
                not isinstance(result, dict)
                or set(result) != {'ok', 'profile', 'epoch', 'pairing_id', 'operation_id', 'digest'}
                or result['ok'] is not True
                or result['profile'] != self.profile or result['epoch'] != self.epoch
                or result['pairing_id'] != self.pairing_id
                or result['operation_id'] != params['operation_id']
                or result['digest'] != params['digest']):
            raise TransportError('Invalid GroupCheck for the pinned S3e route')
        if method == 'ClockSample' and (
                not isinstance(result, dict) or result.keys() != {'wall', 'effective', 'profile', 'epoch'}
                or result['profile'] != self.profile or result['epoch'] != self.epoch
                or any(type(result[key]) is not float or not math.isfinite(result[key])
                       for key in ('wall', 'effective'))):
            raise TransportError('Invalid ClockSample for the pinned S3e route')
        return result
