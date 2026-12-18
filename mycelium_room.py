"""Single-writer group coordinator, local to the originating chat.

The host provides a private journal directory (including its Windows ACL),
an opaque object() per chat, a persistent private chat binding, and bounded,
local policy and peer-clock snapshots. The host supplies canonical provider
identities and pins stable client objects. Policy is scoped to an exact room;
None withdraws group membership, not connectivity. Use leave() to linearize a
local membership/release revocation against send admission. The recipient
independently enforces its own pairing and admission rules.

trusted_clock() returns (boot-scoped clock domain, elapsed seconds), or None
when unavailable. Seconds must include suspend and remain comparable across
process restarts in that domain. Change the domain after reboot or a clock
reset. PeerClock and RPC deadlines still use the transport monotonic clock.
Loss of clock continuity fences the journal for publication and advance; stop
and leave remain available. On a policy read error they return an acknowledgement
with transcript_unavailable=True and no room content.
"""

import hashlib
import json
import math
import os
import sqlite3
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID, uuid4

from mycelium_outbox import Outbox, Route
from mycelium_protocol import (EPOCH, MAX_ENVELOPE_BYTES, MAX_TEXT_BYTES, PROFILE, RpcError,
                               is_group_turn, parse_envelope, probe_consult)
from mycelium_s3e_clock import ClockSample, sample as sample_clock
from mycelium_s3e_route import S3eRouteSnapshot
from mycelium_transport import TransportError


_APPLICATION = 0x4D59524D
_VERSION = 3
_MAX_TTL = 300
_MAX_SAMPLE_AGE = 10
_MAX_POLLS = 32
_OMITTED = 'Some public answers omitted from the group context.'
_SCHEMA = '''
CREATE TABLE identity (host TEXT NOT NULL, salt BLOB NOT NULL, writer TEXT NOT NULL,
    watermark REAL NOT NULL, clock_domain TEXT NOT NULL, clock_value REAL);
CREATE TABLE rooms (id TEXT PRIMARY KEY, topic TEXT NOT NULL, rounds INTEGER NOT NULL,
    expires INTEGER NOT NULL, generation INTEGER NOT NULL DEFAULT 1, stopped INTEGER NOT NULL DEFAULT 0);
CREATE TABLE members (room TEXT NOT NULL, name TEXT NOT NULL, position INTEGER NOT NULL,
    pairing TEXT NOT NULL, destination TEXT NOT NULL, epoch TEXT NOT NULL, binding TEXT NOT NULL,
    left_room INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (room,name));
CREATE TABLE rounds (room TEXT NOT NULL, number INTEGER NOT NULL, generation INTEGER NOT NULL,
    PRIMARY KEY (room,number));
CREATE TABLE turns (room TEXT NOT NULL, number INTEGER NOT NULL, member TEXT NOT NULL,
    operation_id TEXT UNIQUE NOT NULL, destination TEXT NOT NULL, receiver_epoch TEXT NOT NULL,
    operation TEXT NOT NULL DEFAULT 'consult', expires_at INTEGER NOT NULL,
    text TEXT NOT NULL, digest TEXT NOT NULL, sources TEXT NOT NULL, public_until REAL NOT NULL,
    cutoff REAL, attempts INTEGER NOT NULL DEFAULT 0, task_id TEXT,
    state TEXT NOT NULL DEFAULT 'open', answer TEXT, gap TEXT, uncertain INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (room,number,member));
CREATE TABLE IF NOT EXISTS group_manifests (
    room TEXT PRIMARY KEY, members TEXT NOT NULL,
    text_only_verified INTEGER NOT NULL CHECK(text_only_verified=1));
CREATE TABLE IF NOT EXISTS group_runs (
    room TEXT PRIMARY KEY, run_id TEXT UNIQUE NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('running','completed','stopped','expired','blocked')),
    last_round INTEGER NOT NULL DEFAULT 0);
'''


@dataclass(frozen=True)
class Endpoint:
    pairing_id: str
    destination: str
    receiver_epoch: str
    route: Route
    group_opt_in: bool = False
    fresh_tool_free: bool = False
    release: bool = False
    can_send: bool = False
    can_read: bool = False
    provider: str = ''


@dataclass(frozen=True)
class NetworkEndpoint:
    pairing_id: str
    destination: str
    receiver_epoch: str
    route: S3eRouteSnapshot
    group_opt_in: bool = False
    fresh_tool_free: bool = False
    release: bool = False
    can_send: bool = False
    can_read: bool = False
    provider: str = ''


@dataclass(frozen=True)
class PeerClock:
    peer_wall: float
    sampled_at: float
    valid_until: float
    rtt: float
    skew: float


class RoomClockUnavailable(PermissionError):
    pass


def _uuid(value):
    try:
        return isinstance(value, str) and str(UUID(value)) == value
    except ValueError:
        return False


def _number(value):
    return type(value) in (int, float) and abs(value) < 2**53 and math.isfinite(value)


def _clock_sample(source):
    try:
        sample = source()
    except Exception:
        return None
    if not isinstance(sample, tuple) or len(sample) != 2:
        return None
    domain, elapsed = sample
    if not isinstance(domain, str) or not domain or not _number(elapsed) or elapsed < 0:
        return None
    return domain, elapsed


def _encode(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(',', ':')).encode('utf-8')


def _binding(endpoint, salt):
    return hashlib.sha256(endpoint.route.binding(salt).encode('ascii')).hexdigest()


def _private_path(path):
    path = Path(path).absolute()
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ValueError('Room journal must be a regular file')
    if os.name == 'posix':
        for item in (path.parent, path) if path.exists() else (path.parent,):
            info = item.stat()
            if info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise PermissionError('Room journal needs an owner-only home')
    return path


class Room:
    def __init__(self, path, *, owner, host_binding, policy, peer_clock=None, trusted_clock=None,
                 wall=time.time, monotonic=time.monotonic, sleep=time.sleep, turn_seconds=15,
                 _network=False):
        if (type(owner) is not object or not isinstance(host_binding, str) or not host_binding
                or not _number(turn_seconds) or not 1 <= turn_seconds <= 30):
            raise ValueError('Expected opaque owner, private host binding and bounded turn duration')
        if (not callable(trusted_clock)
                or (_network and peer_clock is not None)
                or (not _network and not callable(peer_clock))):
            raise ValueError('Expected a trusted clock and a mode-specific peer clock')
        self._path = _private_path(path)
        self._owner = owner
        self._host = ('network:' if _network else '') + hashlib.sha256(host_binding.encode('utf-8')).hexdigest()
        self._network = _network
        self._policy, self._peer_clock = policy, peer_clock
        self._trusted_clock = trusted_clock
        self._wall, self._mono, self._sleep = wall, monotonic, sleep
        self._turn_seconds = turn_seconds
        self._writer = str(uuid4())
        self._advancing = threading.Lock()
        with self._tx(opening=True) as db:
            self._salt = db.execute('SELECT salt FROM identity').fetchone()[0]
            self._now(db)
            db.execute('UPDATE identity SET writer=?', (self._writer,))

    @classmethod
    def initialize(cls, path, **host):
        path = _private_path(path)
        if type(host['owner']) is not object or not isinstance(host['host_binding'], str) or not host['host_binding']:
            raise ValueError('Expected opaque owner and private host binding')
        sample = _clock_sample(host['trusted_clock'])
        watermark = host.get('wall', time.time)()
        if sample is None or not _number(watermark):
            raise ValueError('Expected trusted room clock and wall time')
        binding = hashlib.sha256(host['host_binding'].encode('utf-8')).hexdigest()
        if host.get('_network'):
            binding = 'network:' + binding
        descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(descriptor)
        db = sqlite3.connect(path)
        try:
            db.executescript('BEGIN IMMEDIATE;\n' + _SCHEMA)
            db.execute(f'PRAGMA application_id={_APPLICATION}')
            db.execute(f'PRAGMA user_version={_VERSION}')
            db.execute('INSERT INTO identity VALUES (?,?,?,?,?,?)', (binding, os.urandom(32), '', watermark, *sample))
            db.commit()
        finally:
            db.close()
        return cls(path, **host)

    @classmethod
    def initialize_network(cls, path, **host):
        """Initialize a Room whose members are enrolled S3e HTTPS pairs."""
        if 'peer_clock' in host:
            raise ValueError('Network Room uses ClockSample, not PeerClock')
        host['_network'] = True
        return cls.initialize(path, **host)

    @classmethod
    def open_network(cls, path, **host):
        """Reopen an existing network Room journal with its enrolled pair snapshots."""
        if 'peer_clock' in host:
            raise ValueError('Network Room uses ClockSample, not PeerClock')
        host['_network'] = True
        return cls(path, **host)

    @contextmanager
    def _tx(self, *, opening=False):
        db = sqlite3.connect(self._path.as_uri() + '?mode=rw', uri=True, timeout=.5)
        db.row_factory = sqlite3.Row
        try:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            if (db.execute('PRAGMA application_id').fetchone()[0] != _APPLICATION
                    or db.execute('PRAGMA user_version').fetchone()[0] != _VERSION):
                raise ValueError('Unsupported room journal; no migration')
            db.execute('''CREATE TABLE IF NOT EXISTS group_manifests
                          (room TEXT PRIMARY KEY, members TEXT NOT NULL,
                           text_only_verified INTEGER NOT NULL CHECK(text_only_verified=1))''')
            db.execute('''CREATE TABLE IF NOT EXISTS group_runs
                          (room TEXT PRIMARY KEY, run_id TEXT UNIQUE NOT NULL,
                           state TEXT NOT NULL CHECK(state IN ('running','completed','stopped','expired','blocked')),
                           last_round INTEGER NOT NULL DEFAULT 0)''')
            identities = db.execute('SELECT host,writer FROM identity').fetchall()
            if (len(identities) != 1 or identities[0]['host'] != self._host
                    or (not opening and identities[0]['writer'] != self._writer)):
                raise PermissionError('Room journal owner or writer changed')
            yield db
            db.commit()
        finally:
            db.close()

    def _auth(self, owner):
        if owner is not self._owner:
            raise PermissionError('Room belongs to another chat')

    def _now(self, db):
        mark, domain, previous = db.execute('SELECT watermark,clock_domain,clock_value FROM identity').fetchone()
        if previous is None:
            return None
        sample = _clock_sample(self._trusted_clock)
        if sample is None or domain != sample[0] or sample[1] < previous:
            db.execute('UPDATE identity SET clock_value=NULL')
            return None
        elapsed = sample[1]
        now = max(mark + (elapsed - previous), self._wall())
        db.execute('UPDATE identity SET watermark=?,clock_value=?', (now, elapsed))
        return now

    def _endpoint(self, room, name):
        endpoint = self._policy(room, name)
        if endpoint is None:
            return None
        if self._network:
            valid_endpoint = type(endpoint) is NetworkEndpoint and type(endpoint.route) is S3eRouteSnapshot
        else:
            valid_endpoint = isinstance(endpoint, Endpoint) and isinstance(endpoint.route, Route)
        if (not valid_endpoint
                or endpoint.group_opt_in is not True
                or endpoint.fresh_tool_free is not True or endpoint.release is not True
                or not isinstance(endpoint.provider, str) or not endpoint.provider
                or not _uuid(endpoint.pairing_id) or not isinstance(endpoint.destination, str)
                or not PROFILE.fullmatch(endpoint.destination) or not isinstance(endpoint.receiver_epoch, str)
                or not EPOCH.fullmatch(endpoint.receiver_epoch)):
            return None
        if self._network and (endpoint.route.pairing_id, endpoint.route.profile, endpoint.route.epoch) != (
                endpoint.pairing_id, endpoint.destination, endpoint.receiver_epoch):
            return None
        provider = ''.join(char for char in endpoint.provider.casefold() if char.isalnum())
        if not provider or 'minimax' in provider or provider.startswith('mcode'):
            return None
        return endpoint

    def _same_route(self, first, second):
        if self._network:
            return first.route is second.route
        return first.route.client is second.route.client

    @staticmethod
    def _members(db, room):
        return db.execute('SELECT * FROM members WHERE room=? AND left_room=0 ORDER BY position', (room,)).fetchall()

    def _current(self, room, members):
        endpoints = {}
        for member in members:
            endpoint = self._endpoint(room, member['name'])
            if endpoint and (endpoint.pairing_id, endpoint.destination, endpoint.receiver_epoch,
                             _binding(endpoint, self._salt)) == (member['pairing'], member['destination'],
                                                                member['epoch'], member['binding']):
                endpoints[member['name']] = endpoint
        return endpoints

    @staticmethod
    def _room(db, room):
        row = db.execute('SELECT * FROM rooms WHERE id=?', (room,)).fetchone()
        if row is None:
            raise ValueError('Unknown room')
        return row

    def configuration(self, owner, room):
        self._auth(owner)
        with self._tx() as db:
            row = db.execute('''SELECT topic,rounds,members FROM rooms LEFT JOIN group_manifests
                                ON rooms.id=group_manifests.room WHERE rooms.id=?''', (room,)).fetchone()
            if row is None:
                return None
            members = None if row['members'] is None else json.loads(row['members'])
            return row['topic'], row['rounds'], members

    def create(self, owner, room, *, topic, members, rounds, ttl, manifest=None):
        """Use a host-provisioned room UUID and a host-sanitized public topic."""
        self._auth(owner)
        if (not _uuid(room) or not isinstance(topic, str) or not topic.strip()
                or len(topic.encode('utf-8')) > 2048 or not isinstance(members, (list, tuple))
                or not 2 <= len(members) <= 5 or any(not isinstance(name, str) or not EPOCH.fullmatch(name)
                                                   for name in members) or len(set(members)) != len(members)
                or type(rounds) is not int or not 1 <= rounds <= 3 or type(ttl) is not int or not 1 <= ttl <= _MAX_TTL):
            raise ValueError('Invalid room, topic, roster, rounds or TTL')
        with self._tx() as db:
            if manifest is not None:
                if (not isinstance(manifest, dict)
                        or set(manifest) != {'members', 'text_only_verified'}
                        or manifest['text_only_verified'] is not True
                        or not isinstance(manifest['members'], list)):
                    raise ValueError('Invalid group manifest')
            pins = []
            for position, name in enumerate(members):
                endpoint = self._endpoint(room, name)
                if endpoint is None or endpoint.can_send is not True or endpoint.can_read is not True:
                    raise PermissionError('Room member has no dedicated released route')
                pins.append((room, name, position, endpoint.pairing_id, endpoint.destination,
                             endpoint.receiver_epoch, _binding(endpoint, self._salt)))
            if len({pin[3] for pin in pins}) != len(pins) or len({pin[6] for pin in pins}) != len(pins):
                raise ValueError('Duplicate pairing or route in roster')
            now = self._now(db)
            if now is not None:
                if manifest is not None:
                    db.execute('INSERT INTO group_manifests VALUES (?,?,1)',
                               (room, json.dumps(manifest['members'], ensure_ascii=False,
                                                 separators=(',', ':'))))
                expiry = math.floor(now) + ttl
                db.execute('INSERT INTO rooms(id,topic,rounds,expires) VALUES (?,?,?,?)', (room, topic, rounds, expiry))
                db.executemany('INSERT INTO members(room,name,position,pairing,destination,epoch,binding) VALUES (?,?,?,?,?,?,?)', pins)
        if now is None:
            raise RoomClockUnavailable('Room clock continuity unavailable')
        return room

    @staticmethod
    def _close_open(db, room, reason):
        db.execute("""UPDATE turns SET state='gap',gap=?,uncertain=(attempts>0)
            WHERE room=? AND state='open'""", (reason, room))

    def _remove(self, db, room, names):
        db.executemany('UPDATE members SET left_room=1 WHERE room=? AND name=?', ((room, name) for name in names))
        db.execute('UPDATE rooms SET generation=generation+1 WHERE id=?', (room,))
        self._close_open(db, room, 'roster_changed')

    def leave(self, owner, room, member):
        self._auth(owner)
        with self._tx() as db:
            stopped = bool(self._room(db, room)["stopped"])
            if member in {item['name'] for item in self._members(db, room)}:
                self._remove(db, room, (member,))
        return self._ack(room, stopped)

    def stop(self, owner, room):
        self._auth(owner)
        with self._tx() as db:
            self._room(db, room)
            db.execute('UPDATE rooms SET stopped=1 WHERE id=?', (room,))
            self._close_open(db, room, 'stopped')
        return self._ack(room, True)

    def _ack(self, room, stopped):
        # The command already committed. A replacement writer may now own the journal.
        try:
            with self._tx() as db:
                return self._view(db, room, acknowledge=True)
        except (PermissionError, sqlite3.Error):
            return dict(room=room, stopped=stopped, transcript_unavailable=True)

    def transcript(self, owner, room):
        self._auth(owner)
        with self._tx() as db:
            return self._view(db, room)

    def run_status(self, owner, room):
        self._auth(owner)
        with self._tx() as db:
            view = self._view(db, room)
            run = db.execute('SELECT run_id,state FROM group_runs WHERE room=?', (room,)).fetchone()
            if run is not None:
                view.update(run_id=run['run_id'], run_state='stopped' if view['stopped'] else run['state'])
            return view

    @staticmethod
    def _readable(turn, endpoints):
        return all(name in endpoints and endpoints[name].can_read is True
                   for name in [turn['member'], *json.loads(turn['sources'])])

    def _view(self, db, room, *, acknowledge=False):
        row = self._room(db, room)
        members = self._members(db, room)
        try:
            endpoints = self._current(room, members)
        except Exception:
            if not acknowledge:
                raise
            return dict(room=room, stopped=bool(row['stopped']), transcript_unavailable=True)
        now = self._now(db)
        expired = now is not None and now >= row['expires']
        fresh = now is not None and not expired and len(members) == len(endpoints)
        entries, public, omitted = [], [], False
        for turn in db.execute('''SELECT turns.*,rounds.generation FROM turns JOIN rounds USING(room,number)
                                  JOIN members ON members.room=turns.room AND members.name=turns.member
                                  WHERE turns.room=? ORDER BY turns.number,members.position''', (room,)):
            entry = {'round': turn['number'], 'author': turn['member']}
            entries.append(entry)
            if turn['state'] == 'answer':
                if (not fresh or now >= turn['public_until'] or turn['generation'] != row['generation']
                        or not self._readable(turn, endpoints)):
                    entry['gap'] = 'no_longer_released'
                    continue
                answer = dict(entry, text=turn['answer'])
                if len(_encode([*public, answer])) <= MAX_TEXT_BYTES:
                    public.append(answer)
                    entry['text'] = turn['answer']
                else:
                    entry['gap'] = 'answer_omitted'
                    omitted = True
            else:
                entry['gap'] = turn['gap'] or 'pending'
                if turn['uncertain'] or (turn['state'] == 'open' and turn['attempts']):
                    entry['in_flight'] = True
                omitted |= entry['gap'] == 'answer_omitted'
        return dict(room=room, topic=row['topic'], stopped=bool(row['stopped']), expired=expired,
                    entries=entries, omission=_OMITTED if omitted else None)

    def _make_turn(self, row, number, member, history, omitted, *, group):
        turn = dict(operation_id=f"room-{row['generation']}:{uuid4()}", destination=member['destination'],
                    receiver_epoch=member['epoch'], operation='consult', expires_at=row['expires'])
        retained = list(history)
        while True:
            text = dict(kind='mycelium-group-turn' if group else 'mycelium-room-turn',
                        topic=row['topic'], round=number,
                        previous=[dict(author=prior['member'], text=prior['answer']) for prior in retained])
            if group:
                text['group_id'] = row['id']
            if omitted or len(retained) < len(history):
                text['omission'] = _OMITTED
            encoded = _encode(text)
            turn['text'] = encoded.decode('utf-8')
            params = Outbox.params(turn)
            frame = dict(jsonrpc='2.0', id='0' * 36, method='SendMessage', params=params)
            if len(encoded) <= MAX_TEXT_BYTES and len(_encode(frame)) <= MAX_ENVELOPE_BYTES:
                turn['digest'] = parse_envelope(params)['digest']
                authors = {author for prior in retained for author in [prior['member'], *json.loads(prior['sources'])]}
                turn['sources'] = _encode(sorted(authors)).decode('utf-8')
                turn['public_until'] = min([row['expires'], *(prior['public_until'] for prior in retained)])
                return turn
            if not retained:
                raise ValueError('Room topic does not fit the transport')
            retained.pop(max(range(len(retained)), key=lambda index: len(_encode(retained[index]['answer']))))

    def _next(self, db, room):
        row = self._room(db, room)
        now = self._now(db)
        if row['stopped'] or now is None or now >= row['expires']:
            reason = 'stopped' if row['stopped'] else 'clock_unavailable' if now is None else 'expired'
            self._close_open(db, room, reason)
            return []
        members = self._members(db, room)
        endpoints = self._current(room, members)
        removed = [member['name'] for member in members if member['name'] not in endpoints]
        if removed:
            self._remove(db, room, removed)
            row, members = self._room(db, room), self._members(db, room)
        if len(members) < 2:
            return []
        previous = db.execute('SELECT * FROM rounds WHERE room=? ORDER BY number DESC LIMIT 1', (room,)).fetchone()
        history, omitted = [], False
        if previous is not None:
            pending = db.execute("""SELECT operation_id FROM turns JOIN members
                ON turns.room=members.room AND turns.member=members.name
                WHERE turns.room=? AND number=? AND state='open' ORDER BY members.position""",
                                 (room, previous['number'])).fetchall()
            if pending:
                return [item['operation_id'] for item in pending]
            if previous['generation'] == row['generation']:
                prior = db.execute('''SELECT turns.* FROM turns JOIN members
                    ON turns.room=members.room AND turns.member=members.name
                    WHERE turns.room=? AND number=? ORDER BY members.position''', (room, previous['number']))
                for turn in prior:
                    if turn['state'] == 'answer' and now < turn['public_until'] and self._readable(turn, endpoints):
                        history.append(turn)
                    elif turn['gap'] == 'answer_omitted' or turn['state'] == 'answer':
                        omitted = True
        number = 1 if previous is None else previous['number'] + 1
        if number > row['rounds']:
            return []
        # A host may supply the roster via policy instead of the CLI manifest.
        group = self._network or db.execute(
            'SELECT 1 FROM group_manifests WHERE room=?', (room,)).fetchone() is not None
        db.execute('INSERT INTO rounds VALUES (?,?,?)', (room, number, row['generation']))
        result = []
        for member in members:
            turn = self._make_turn(row, number, member, history, omitted, group=group)
            db.execute('''INSERT INTO turns(room,number,member,operation_id,destination,receiver_epoch,
                          expires_at,text,digest,sources,public_until) VALUES (:room,:number,:member,:operation_id,
                          :destination,:receiver_epoch,:expires_at,:text,:digest,:sources,:public_until)''',
                       dict(turn, room=room, number=number, member=member['name']))
            result.append(turn['operation_id'])
        return result

    def advance(self, owner, room):
        """Run or recover at most one round with serial, bounded exchanges."""
        self._auth(owner)
        if not self._advancing.acquire(blocking=False):
            raise RuntimeError('Room coordinator already advancing')
        try:
            with self._tx() as db:
                operations = self._next(db, room)
            for operation in operations:
                self._turn(operation)
            return self.transcript(owner, room)
        finally:
            self._advancing.release()

    def run(self, owner, room):
        """Continue one persisted group run through all rounds after a restart."""
        self._auth(owner)
        already_completed = False
        with self._tx() as db:
            row = self._room(db, room)
            run = db.execute('SELECT * FROM group_runs WHERE room=?', (room,)).fetchone()
            if run is None:
                run_id = str(uuid4())
                db.execute('INSERT INTO group_runs(room,run_id,state,last_round) VALUES (?,?,?,0)',
                           (room, run_id, 'running'))
            else:
                run_id = run['run_id']
                already_completed = run['state'] in ('completed', 'blocked', 'stopped', 'expired')
        if already_completed:
            return self.run_status(owner, room)
        while True:
            view = self.advance(owner, room)
            with self._tx() as db:
                row = self._room(db, room)
                # Revalidate the trusted clock after the last remote turn and
                # before committing a terminal state.  A clock-domain change
                # in this window makes completion unverifiable.
                current_now = self._now(db)
                latest = db.execute('SELECT COALESCE(MAX(number),0) FROM rounds WHERE room=?', (room,)).fetchone()[0]
                open_turn = db.execute("SELECT 1 FROM turns WHERE room=? AND state='open' LIMIT 1", (room,)).fetchone()
                if row['stopped']:
                    state = 'stopped'
                # The terminal transaction owns the final TTL decision.  The
                # view was produced before this transaction and can therefore
                # become stale while the last remote turn is being committed.
                # A lost clock must remain blocked even when that older view
                # happened to report expiry.
                elif current_now is None:
                    state = 'blocked'
                elif current_now >= row['expires'] or view.get('expired'):
                    state = 'expired'
                elif latest >= row['rounds'] and open_turn is None:
                    state = 'completed'
                elif open_turn is None and db.execute(
                        "SELECT count(*) FROM members WHERE room=? AND left_room=0", (room,)).fetchone()[0] < 2:
                    state = 'blocked'
                elif open_turn is None and (view.get('transcript_unavailable') or any(
                        entry.get('gap') == 'clock_unavailable' for entry in view.get('entries', []))):
                    state = 'blocked'
                else:
                    state = 'running'
                db.execute('UPDATE group_runs SET state=?,last_round=? WHERE room=?', (state, latest, room))
            if state != 'running':
                if state == 'stopped' and not view['stopped']:
                    view = self._ack(room, True)
                elif state in ('expired', 'blocked'):
                    # The pre-transaction view may contain answers that were
                    # public before the terminal clock check. Re-read after
                    # committing the state so expiry or clock loss also fences
                    # the returned transcript.
                    view = self.run_status(owner, room)
                # stop_group may commit between the terminal transaction and
                # the status reread. Prefer the state observed in that fresh
                # view so stopped=True is never paired with stale state.
                return dict(view, run_id=run_id, run_state=view.get('run_state', state))

    @staticmethod
    def _row(db, operation):
        return db.execute('''SELECT turns.*,rounds.generation FROM turns JOIN rounds USING(room,number)
                             WHERE operation_id=?''', (operation,)).fetchone()

    def _gate(self, db, turn, *, sending):
        room = self._room(db, turn['room'])
        if room['stopped'] or turn['state'] != 'open' or room['generation'] != turn['generation']:
            return None, None
        members = self._members(db, room['id'])
        endpoints = self._current(room['id'], members)
        now = self._now(db)
        if now is None or now >= min(turn['public_until'], turn['cutoff']):
            return None, now
        if len(members) != len(endpoints) or not self._readable(turn, endpoints):
            return None, now
        endpoint = endpoints[turn['member']]
        if sending and endpoint.can_send is not True:
            return None, now
        return endpoint, now

    def _network_now(self, endpoint, proof):
        if not self._network or not isinstance(proof, ClockSample):
            return None
        try:
            return proof.now(endpoint.route.binding(self._salt), self._trusted_clock(), self._wall())
        except Exception:
            return None

    def _clock_bounds(self, row, now, sample, endpoint=None):
        mono = self._mono()
        if self._network:
            remote_now = self._network_now(endpoint, sample)
            if remote_now is None or remote_now >= row['expires_at']:
                return mono, now
            public_until = min(row['public_until'], now + row['expires_at'] - remote_now)
            return min(mono + min(public_until - now, row['cutoff'] - now), mono + 4), public_until
        if (not isinstance(sample, PeerClock)
                or not all(_number(value) for value in (sample.peer_wall, sample.sampled_at, sample.valid_until,
                                                        sample.rtt, sample.skew))
                or not 0 <= mono - sample.sampled_at < _MAX_SAMPLE_AGE or sample.valid_until <= mono
                or sample.peer_wall <= 0 or sample.rtt < 0 or sample.skew < 0):
            return mono, now
        conservative = max(now, sample.peer_wall + mono - sample.sampled_at) + sample.rtt + sample.skew
        public_until = min(row['public_until'], now + row['expires_at'] - conservative)
        return min(sample.valid_until, sample.sampled_at + _MAX_SAMPLE_AGE,
                   mono + min(public_until, row['cutoff']) - now, mono + 4), public_until

    @staticmethod
    def _same(old, new):
        return (new is not None and old['attempts'] == new['attempts'] and old['task_id'] == new['task_id']
                and old['generation'] == new['generation'])

    @staticmethod
    def _answer(turn, task, task_id):
        artifact, = task['artifacts']
        part, = artifact['parts']
        answer = part['text']
        if (artifact['artifactId'] != task_id or set(part) != {'text'}
                or not isinstance(answer, str) or not answer.strip()):
            raise ValueError('Invalid public answer artifact')
        if len(_encode([dict(round=turn['number'], author=turn['member'], text=answer)])) > MAX_TEXT_BYTES:
            return None
        return answer

    def _gap(self, operation, reason, *, uncertain=False):
        with self._tx() as db:
            db.execute("""UPDATE turns SET state='gap',gap=?,uncertain=(? AND attempts>0)
                WHERE operation_id=? AND state='open'""", (reason, uncertain, operation))

    def _exchange(self, row, *, sending, retry=False):
        started = self._mono()
        with self._tx() as db:
            endpoint, now = self._gate(db, row, sending=sending)
            if endpoint is None:
                return 'policy_or_deadline', None
        if self._network:
            limit = started + (min(row['public_until'], row['cutoff']) - now)
            if self._mono() >= limit:
                return 'stale_clock_or_expired', None

            def authorize_probe():
                with self._tx() as db:
                    current = self._row(db, row['operation_id'])
                    if not self._same(row, current):
                        return False
                    candidate, _ = self._gate(db, current, sending=sending)
                    return (candidate is not None and self._same_route(candidate, endpoint)
                            and self._mono() < limit)

            try:
                sample = sample_clock(endpoint.route, self._salt, self._trusted_clock, wall=self._wall,
                                      deadline=limit, before_post=authorize_probe)
            except (OSError, RpcError, TimeoutError, TransportError, ValueError):
                sample = None
        else:
            with self._tx():
                sample = self._peer_clock(row['room'], row['member'], endpoint)
        deadline, _ = self._clock_bounds(row, now, sample, endpoint)
        if self._mono() >= deadline:
            return 'stale_clock_or_expired', None
        lock, active, entered = threading.Lock(), True, False

        def before_post():
            nonlocal entered
            with lock:
                if not active or entered:
                    return False
                with self._tx() as db:
                    current = self._row(db, row['operation_id'])
                    if not self._same(row, current):
                        return False
                    candidate, now = self._gate(db, current, sending=sending)
                    if (candidate is None or not self._same_route(candidate, endpoint)
                            or self._mono() >= min(deadline, self._clock_bounds(current, now, sample, candidate)[0])
                            or (self._network and self._network_now(candidate, sample) is None)):
                        return False
                    if sending:
                        if current['task_id'] is not None or current['attempts'] != int(retry):
                            return False
                        db.execute('UPDATE turns SET attempts=attempts+1 WHERE operation_id=?', (row['operation_id'],))
                entered = True
                return True

        def call(method, params, *, guard=before_post):
            if self._network:
                return endpoint.route.call(method, params, deadline=deadline, before_post=guard)
            return endpoint.route.client.call(method, params, deadline=deadline, before_post=guard)

        def before_group_check():
            with lock:
                if not active:
                    return False
                with self._tx() as db:
                    current = self._row(db, row['operation_id'])
                    if (not self._same(row, current) or current['task_id'] is not None
                            or current['attempts'] != int(retry)):
                        return False
                    candidate, current_now = self._gate(db, current, sending=True)
                    return (candidate is not None and self._same_route(candidate, endpoint)
                            and self._mono() < min(deadline, self._clock_bounds(
                                current, current_now, sample, candidate)[0])
                            and self._network_now(candidate, sample) is not None)

        try:
            if sending and self._network:
                if not is_group_turn(row['text']):
                    return 'recipient_denied', None
                group_params = dict(profile=endpoint.route.profile, epoch=endpoint.route.epoch,
                                    pairing_id=endpoint.route.pairing_id,
                                    operation_id=row['operation_id'], digest=row['digest'])
                call('GroupCheck', group_params, guard=before_group_check)
            response = (call('SendMessage', Outbox.params(row)) if sending else
                        probe_consult(call, row['operation_id'], row['receiver_epoch'], row['destination']))
        except RpcError as error:
            return ('recipient_denied' if error.code in {-32050, -32009, -32601, -32602, -32600}
                    else 'rpc_failed'), None
        except TimeoutError:
            return 'timeout', None
        except TransportError as error:
            message = str(error)
            if self._network and 'claim no longer valid' in message:
                return 'stale_clock_or_expired', None
            return ('timeout' if 'deadline exceeded' in message else 'rpc_failed'), None
        except (OSError, ValueError):
            return 'rpc_failed', None
        finally:
            with lock:
                active = False
        if not entered:
            return 'policy_or_deadline', None
        if self._network and self._network_now(endpoint, sample) is None:
            return 'stale_clock_or_expired', None
        answer = None
        missing = not sending and response is None
        if not missing:
            task = (response.get('task') if isinstance(response, dict) else None) if sending else response
            try:
                task_id, status = Outbox._validate_task(row, task)
                if status == 'TASK_STATE_COMPLETED':
                    answer = self._answer(row, task, task_id)
            except (KeyError, TypeError, ValueError):
                return 'invalid_receipt', None
        with self._tx() as db:
            current = self._row(db, row['operation_id'])
            candidate, now = self._gate(db, current, sending=sending)
            if candidate is None:
                return 'policy_or_deadline', None
            current_deadline, public_until = self._clock_bounds(current, now, sample, candidate)
            if (not self._same_route(candidate, endpoint)
                    or current['attempts'] != row['attempts'] + int(sending) or current['task_id'] != row['task_id']
                    or self._mono() >= min(deadline, current_deadline)):
                return 'policy_or_deadline', None
            if missing:
                return 'missing', None
            if status == 'TASK_STATE_COMPLETED':
                if answer is None:
                    db.execute("UPDATE turns SET task_id=?,state='gap',gap='answer_omitted' WHERE operation_id=?",
                               (task_id, row['operation_id']))
                else:
                    db.execute("UPDATE turns SET task_id=?,state='answer',answer=?,public_until=? WHERE operation_id=?",
                               (task_id, answer, public_until, row['operation_id']))
                return 'complete', None
            db.execute('UPDATE turns SET task_id=? WHERE operation_id=?', (task_id, row['operation_id']))
            return 'observed', status

    def _turn(self, operation):
        with self._tx() as db:
            row = self._row(db, operation)
            if row['state'] != 'open':
                return
            now = self._now(db)
            if now is None:
                self._close_open(db, row['room'], 'clock_unavailable')
                return
            if row['cutoff'] is None:
                db.execute('UPDATE turns SET cutoff=? WHERE operation_id=?',
                           (min(row['expires_at'], now + self._turn_seconds), operation))
                row = self._row(db, operation)
        if row['attempts'] == 0:
            outcome, _ = self._exchange(row, sending=True)
            if outcome == 'complete':
                return
            with self._tx() as db:
                current = self._row(db, operation)
            if not current['attempts'] or outcome == 'recipient_denied':
                self._gap(operation, outcome)
                return
        for poll in range(_MAX_POLLS):
            with self._tx() as db:
                row = self._row(db, operation)
                if row['state'] != 'open':
                    return
                now = self._now(db)
                if now is None:
                    self._close_open(db, row['room'], 'clock_unavailable')
                    return
                remaining = row['cutoff'] - now
            if remaining <= 0:
                break
            outcome, status = self._exchange(row, sending=False)
            if outcome == 'complete':
                return
            if outcome == 'missing' and row['attempts'] == 1 and row['task_id'] is None:
                retry, _ = self._exchange(row, sending=True, retry=True)
                if retry == 'complete':
                    return
                with self._tx() as db:
                    current = self._row(db, operation)
                if current['attempts'] == row['attempts']:
                    self._gap(operation, retry)
                    return
                if retry in {'policy_or_deadline', 'stale_clock_or_expired', 'recipient_denied'}:
                    self._gap(operation, retry, uncertain=retry != 'recipient_denied')
                    return
            elif outcome == 'observed' and status in {'TASK_STATE_SUBMITTED', 'TASK_STATE_WORKING'}:
                if poll + 1 < _MAX_POLLS:
                    self._sleep(min(1, remaining))
            else:
                if outcome == 'observed':
                    outcome = 'remote_terminal' if status in {'TASK_STATE_FAILED', 'TASK_STATE_CANCELED'} else 'invalid_receipt'
                self._gap(operation, outcome, uncertain=outcome != 'remote_terminal')
                return
        self._gap(operation, 'timeout', uncertain=True)
