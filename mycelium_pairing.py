"""Direct pairing state and ACLs in the authoritative receiver Journal."""

import hashlib
import hmac
import json
import re
import secrets
from dataclasses import dataclass, field
from ipaddress import ip_address
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from mycelium_protocol import EPOCH, PROFILE, canonical_json
from mycelium_store import CAPABILITIES
from mycelium_pull import PULL_CAPABILITY


PAIR_PATH = '/v1/mycelium/pair'
MAX_TTL = 300
PAIRING_SCHEMA = '''
CREATE TABLE IF NOT EXISTS pairings (
    pairing_id TEXT PRIMARY KEY, invite_digest TEXT NOT NULL, expires_at REAL NOT NULL,
    secret_digest TEXT, state TEXT NOT NULL CHECK(state IN ('invited', 'paired', 'expired', 'revoked')),
    peer_label_digest TEXT, verifier TEXT UNIQUE, capabilities TEXT
)
'''
_HEX_DIGEST = re.compile(r'[0-9a-f]{64}')
_TOKEN = re.compile(r'[A-Za-z0-9_-]{43}')
_DNS_LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')


def validate_endpoint(endpoint):
    error = 'Expected a canonical HTTPS endpoint at ' + PAIR_PATH
    if not isinstance(endpoint, str) or not re.fullmatch(r'[!-~]+', endpoint):
        raise ValueError(error)
    try:
        parts = urlsplit(endpoint)
        host, port = parts.hostname, parts.port
    except ValueError:
        raise ValueError(error) from None
    if not host or port in (0, 443):
        raise ValueError(error)
    try:
        address = ip_address(host)
    except ValueError:
        if (len(host) > 253 or not all(_DNS_LABEL.fullmatch(label) for label in host.split('.'))
                or all(char in '0123456789.' for char in host)):
            raise ValueError(error) from None
        authority = host
    else:
        if '%' in host:
            raise ValueError(error)
        authority = f'[{address}]' if address.version == 6 else str(address)
    if port is not None:
        authority += f':{port}'
    if endpoint != f'https://{authority}{PAIR_PATH}':
        raise ValueError(error)
    return parts


MAILBOX_ROLES = {'mailbox.write', 'mailbox.read'}


def _capabilities(values):
    if (not isinstance(values, (list, tuple, set, frozenset)) or not values
            or any(not isinstance(value, str) or value not in CAPABILITIES | MAILBOX_ROLES for value in values)):
        raise ValueError('Invalid pairing capability')
    if MAILBOX_ROLES.intersection(values) and (len(set(values)) != 2 or 'status.read' not in values):
        raise ValueError('Use one dedicated mailbox role with status.read')
    return tuple(sorted(set(values)))


def _pairing_id(value):
    try:
        if isinstance(value, str) and len(value) == 36 and str(UUID(value)) == value:
            return value
    except ValueError:
        pass
    raise ValueError('Invalid pairing ID')


def _hash(value):
    return hashlib.sha256(value.encode('ascii')).hexdigest()


def _invite_digest(invite):
    try:
        return _hash(canonical_json(invite))
    except (TypeError, ValueError, RecursionError, OverflowError):
        raise ValueError('Invalid pairing invite') from None


@dataclass(frozen=True)
class PairingInvite:
    pairing_id: str
    profile: str
    receiver_epoch: str
    endpoint: str
    endpoint_fingerprint: str
    capabilities: tuple[str, ...]
    expires_at: float
    secret: str = field(repr=False)

    def public(self):
        return {
            'pairing_id': self.pairing_id,
            'profile': self.profile,
            'receiver_epoch': self.receiver_epoch,
            'endpoint': self.endpoint,
            'endpoint_fingerprint': self.endpoint_fingerprint,
            'capabilities': list(self.capabilities),
            'expires_at': self.expires_at,
        }


class PairingStore:
    def __init__(self, journal):
        self.journal = journal
        with journal.transaction() as connection:
            if connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='pairings'").fetchone() is None:
                raise ValueError('Pairing must be explicitly installed on this journal')

    @classmethod
    def install(cls, journal):
        with journal.transaction() as connection:
            connection.execute(PAIRING_SCHEMA)
        return cls(journal)

    def create_invite(self, endpoint, endpoint_fingerprint, capabilities, *, ttl=300):
        validate_endpoint(endpoint)
        if (not isinstance(endpoint_fingerprint, str) or not endpoint_fingerprint.startswith('sha256:')
                or not _HEX_DIGEST.fullmatch(endpoint_fingerprint[7:])):
            raise ValueError('Invalid endpoint SHA256 fingerprint')
        if type(ttl) not in (int, float) or not 0 < ttl <= MAX_TTL:
            raise ValueError('Invite TTL must be positive and no longer than 300 seconds')
        allowed = _capabilities(capabilities)
        if PULL_CAPABILITY in allowed and set(allowed) != {PULL_CAPABILITY, 'status.read'}:
            raise ValueError('Pull pairing must allow only pull and status.read')
        if 'status.read' not in allowed:
            raise ValueError('Invite must allow status.read')
        if (not isinstance(self.journal.profile, str) or not PROFILE.fullmatch(self.journal.profile)
                or not isinstance(self.journal.epoch, str) or not EPOCH.fullmatch(self.journal.epoch)):
            raise ValueError('Invalid journal profile or epoch')

        with self.journal.transaction() as connection:
            invite = PairingInvite(str(uuid4()), self.journal.profile, self.journal.epoch,
                                   endpoint, endpoint_fingerprint, allowed,
                                   self.journal.clock() + ttl, secrets.token_urlsafe(32))
            connection.execute('''INSERT INTO pairings
                (pairing_id, invite_digest, expires_at, secret_digest, state)
                VALUES (?, ?, ?, ?, 'invited')''',
                (invite.pairing_id, _invite_digest(invite.public()), invite.expires_at, _hash(invite.secret)))
        return invite

    def accept(self, invite, secret, peer_id, *, verifier, requested_capabilities):
        if not isinstance(invite, dict):
            raise ValueError('Invalid pairing invite')
        pairing_id = _pairing_id(invite.get('pairing_id'))
        with self.journal.transaction() as connection:
            row = connection.execute('SELECT * FROM pairings WHERE pairing_id=?', (pairing_id,)).fetchone()
            if row is None or row['state'] == 'revoked':
                raise ValueError('Pairing is not available')
            if row['secret_digest'] is not None and self.journal.clock() < row['expires_at']:
                return self._accept_current(connection, row, invite, secret, peer_id, verifier,
                                            requested_capabilities)
            connection.execute('''UPDATE pairings SET secret_digest=NULL,
                state=CASE state WHEN 'invited' THEN 'expired' ELSE state END WHERE pairing_id=?''', (pairing_id,))
        raise ValueError('Pairing invite expired')

    def _accept_current(self, connection, row, invite, secret, peer_id, verifier, requested_capabilities):
        if not hmac.compare_digest(_invite_digest(invite), row['invite_digest']):
            raise ValueError('Pairing invite changed')
        if (not isinstance(secret, str) or not _TOKEN.fullmatch(secret)
                or not hmac.compare_digest(_hash(secret), row['secret_digest'])):
            raise ValueError('Pairing secret rejected')
        if (not isinstance(peer_id, str) or not 1 <= len(peer_id) <= 128
                or not peer_id.isprintable() or not peer_id.strip()):
            raise ValueError('Invalid peer label')
        if not isinstance(verifier, str) or not _HEX_DIGEST.fullmatch(verifier):
            raise ValueError('Invalid bearer verifier')
        requested = _capabilities(requested_capabilities)
        if 'status.read' not in requested or not set(requested).issubset(invite['capabilities']):
            raise ValueError('Requested capabilities must be allowed and include status.read')

        pairing_id = row['pairing_id']
        encoded = canonical_json(requested)
        label_digest = _hash(canonical_json(peer_id))
        if row['state'] == 'paired':
            if (row['peer_label_digest'] != label_digest or not hmac.compare_digest(row['verifier'], verifier)
                    or row['capabilities'] != encoded):
                raise ValueError('Pairing conflict')
        else:
            if connection.execute('SELECT 1 FROM pairings WHERE verifier=?', (verifier,)).fetchone():
                raise ValueError('Pairing verifier conflict')
            connection.execute('''UPDATE pairings SET state='paired', peer_label_digest=?, verifier=?,
                capabilities=? WHERE pairing_id=?''', (label_digest, verifier, encoded, pairing_id))
            connection.executemany('INSERT INTO grants (sender, destination, capability) VALUES (?, ?, ?)',
                                   (('pair:' + pairing_id, self.journal.profile, cap) for cap in requested))
        return self._receipt(pairing_id, list(requested))

    def _receipt(self, pairing_id, capabilities):
        return {'state': 'paired', 'pairing_id': pairing_id, 'principal': 'pair:' + pairing_id,
                'profile': self.journal.profile, 'receiver_epoch': self.journal.epoch,
                'capabilities': capabilities}

    def _active_pair(self, token):
        if not isinstance(token, str) or not _TOKEN.fullmatch(token):
            return None
        with self.journal.transaction() as connection:
            return connection.execute("SELECT * FROM pairings WHERE verifier=? AND state='paired'",
                                      (_hash(token),)).fetchone()

    def authenticate(self, token):
        row = self._active_pair(token)
        return 'pair:' + row['pairing_id'] if row is not None else None

    def status(self, token):
        row = self._active_pair(token)
        if row is None:
            raise ValueError('Pairing authentication required')
        return self._receipt(row['pairing_id'], json.loads(row['capabilities']))

    def revoke(self, pairing_id):
        pairing_id = _pairing_id(pairing_id)
        with self.journal.transaction() as connection:
            changed = connection.execute("UPDATE pairings SET state='revoked', secret_digest=NULL WHERE pairing_id=?",
                                         (pairing_id,)).rowcount
            if not changed:
                raise ValueError('Unknown pairing')
            connection.execute('DELETE FROM grants WHERE sender=?', ('pair:' + pairing_id,))
            # Pull operations live in this same Journal transaction when the
            # outbound-only extension is enabled.
            if connection.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='pull_operations'"
            ).fetchone():
                connection.execute(
                    "UPDATE pull_operations SET state='revoked' "
                    "WHERE pairing_id=? AND state != 'finished'", (pairing_id,))


__all__ = ['PairingInvite', 'PairingStore', 'validate_endpoint']
