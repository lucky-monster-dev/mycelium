"""Private CLI and MCP stdio bridge for S3e-backed MYCELIUM groups."""

import asyncio
import errno
import json
import os
import stat
import sqlite3
import subprocess
import threading
from contextlib import closing, contextmanager
from pathlib import Path
from uuid import UUID, uuid5

import mycelium_credentials as records
from mycelium_boot import trusted_clock
from mycelium_chat import REQUEST_ID, _error, _result, _serve_stdio, _valid_arguments
from mycelium_room import NetworkEndpoint, Room, RoomClockUnavailable
from mycelium_s3e_route import S3eRouteSnapshot


_REQUEST_NAMESPACE = UUID('7edc1f87-5f2d-4ed1-8c8f-0e497a5f3dfe')
_GROUP_TOOLS = {
    'discuss_group': ('Run or resume a discussion with the operator-selected group.', ('request_id', 'topic')),
    'group_status': ('Read a discussion without sending a question.', ('request_id',)),
    'stop_group': ('Stop a discussion locally; a turn already admitted may still finish remotely.', ('request_id',)),
}


def register(sub):
    """Register local commands; --home must already be private (ACL on Windows)."""
    group = sub.add_parser('group', help='Operate a local group in a private chat home')
    actions = group.add_subparsers(dest='group_action', required=True)
    create = actions.add_parser('create', help='Create a network-backed group')
    create.add_argument('id')
    create.add_argument('--topic', required=True)
    chat = actions.add_parser('chat', help='Expose one fixed group over MCP stdio')
    chat.add_argument('--label', default='mycelium-group-chat')
    for command in (create, chat):
        command.add_argument('--member', dest='members', action='append', nargs=3,
                             metavar=('NAME', 'PROVIDER', 'CA'), required=True)
        command.add_argument('--rounds', type=int, default=2)
        command.add_argument('--ttl', type=int, default=180)
        command.add_argument('--text-only-verified', action='store_true', required=True)
    prepare = actions.add_parser('prepare', help='Create and lock a private group home')
    prepare.set_defaults(group_prepare=True)
    for action in ('advance', 'run', 'status'):
        command = actions.add_parser(action)
        command.add_argument('id')
    leave = actions.add_parser('leave')
    leave.add_argument('id')
    leave.add_argument('name')
    stop = actions.add_parser('stop')
    stop.add_argument('id')


def _canonical_uuid(value):
    try:
        if not isinstance(value, str) or str(UUID(value)) != value:
            raise ValueError
    except (ValueError, AttributeError):
        raise ValueError('Group ID must be a canonical UUID') from None
    return value


def _is_reparse(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    return path.is_symlink() or bool(getattr(info, 'st_file_attributes', 0)
                                     & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0))


def _private_home(value, *, create=False, configure=False):
    home = Path(value).absolute()
    if _is_reparse(home):
        raise PermissionError('Group home must be a local directory, not a link')
    created = not home.exists()
    if created and create:
        home.mkdir(mode=0o700, parents=True)
    if not home.is_dir():
        raise ValueError('Provide an existing private group home')
    home = home.resolve(strict=True)
    if os.name == 'nt' and home.drive.startswith('\\'):
        raise ValueError('Group home must be local')
    if configure and any(home.iterdir()):
        raise ValueError('Prepare an empty group home before joining members')
    if os.name == 'nt':
        _windows_private_home(home, configure=configure)
    if os.name == 'posix':
        if configure:
            home.chmod(0o700)
        info = home.stat()
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise PermissionError('Group home needs owner-only permissions')
    return home


@contextmanager
def _lock_home(home):
    path = home / 'group.lock'
    if _is_reparse(path):
        raise PermissionError('Group lock must not be a link')
    descriptor = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise PermissionError('Group lock must be a regular file')
        try:
            if os.name == 'nt':
                import msvcrt

                msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            if error.errno in {errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK, errno.EDEADLK}:
                raise PermissionError('Busy: group home is already in use') from None
            raise
        yield
    finally:
        os.close(descriptor)


def _windows_private_home(home, *, configure):
    """Configure or verify a group home without changing it during create."""
    # Resolve ACLs to SIDs rather than parsing localized icacls display names.
    script = r"""
$ErrorActionPreference = 'Stop'
$path = $env:MYCELIUM_ACL_HOME
$me = [Security.Principal.WindowsIdentity]::GetCurrent().User
$trusted = @($me.Value, 'S-1-5-18', 'S-1-5-32-544')
$acl = [IO.Directory]::GetAccessControl($path)
if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted) { exit 1 }
if ($env:MYCELIUM_ACL_PREPARE -eq '1') {
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in $trusted) {
        $id = [Security.Principal.SecurityIdentifier]::new($sid)
        $acl.SetAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $id,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
    }
    [IO.Directory]::SetAccessControl($path, $acl)
    $acl = [IO.Directory]::GetAccessControl($path)
}
if (!$acl.AreAccessRulesProtected) { exit 1 }
$ownerRule = $false
foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
    if ($rule.AccessControlType -eq 'Allow') {
        if ($rule.IdentityReference.Value -ne 'S-1-3-4' -and $rule.IdentityReference.Value -notin $trusted) { exit 1 }
        if ($rule.IdentityReference.Value -eq $me.Value -and
            ($rule.InheritanceFlags -band 3) -eq 3) { $ownerRule = $true }
    }
}
if (!$ownerRule) { exit 1 }
"""
    check = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', script],
                           env=dict(os.environ, MYCELIUM_ACL_HOME=str(home),
                                    MYCELIUM_ACL_PREPARE='1' if configure else '0'),
                           capture_output=True, timeout=15)
    if check.returncode:
        raise PermissionError('Group home requires a private Windows ACL; use group prepare on an empty home')


def _alias(value):
    from mycelium import ALIAS

    if not isinstance(value, str) or not ALIAS.fullmatch(value) or value == 'default':
        raise ValueError('Use a named agent alias (agent-NAME) for each group member')
    return value


def _pair_path(home, alias):
    from mycelium import agent_home

    location = agent_home(home, alias)
    return location / 'peer'


def _provider(value):
    if not isinstance(value, str) or not value.strip() or not value.isprintable():
        raise ValueError('Provider is required')
    normalized = ''.join(char for char in value.casefold() if char.isalnum())
    if not normalized or 'minimax' in normalized or normalized.startswith('mcode'):
        raise ValueError('MiniMax providers are not allowed in groups')
    return value


def _member_specs(values):
    if not isinstance(values, list) or not 2 <= len(values) <= 5:
        raise ValueError('A group needs 2 to 5 members')
    result = []
    names = set()
    for value in values:
        if not isinstance(value, (list, tuple)) or len(value) != 3:
            raise ValueError('Each member requires NAME PROVIDER CA')
        name, provider, ca = value
        _alias(name)
        if name in names:
            raise ValueError('Duplicate group member')
        if not isinstance(ca, (str, os.PathLike)) or not str(ca):
            raise ValueError('CA path is required')
        names.add(name)
        result.append([name, _provider(provider), str(Path(ca).absolute())])
    return result


def _validate_manifest(data, room):
    if (data.keys() != {'room', 'members', 'text_only_verified'}
            or data['room'] != room or data['text_only_verified'] is not True):
        raise ValueError('Group metadata is invalid')
    return _member_specs(data['members'])


def _manifest_data(journal, legacy, room):
    try:
        with closing(sqlite3.connect(journal)) as db:
            row = db.execute('SELECT members FROM group_manifests WHERE room=?', (room,)).fetchone()
            if row is not None:
                return _member_specs(json.loads(row[0]))
    except sqlite3.DatabaseError:
        pass
    if not legacy.is_file():
        raise ValueError('Group metadata is missing')
    return _validate_manifest(records.load(legacy), room)


def _endpoint(pair, provider, ca):
    route = S3eRouteSnapshot.from_pair(pair, ca_file=ca, group=True)
    return NetworkEndpoint(route.pairing_id, route.profile, route.epoch, route,
                           group_opt_in=True, fresh_tool_free=True, release=True,
                           can_send=True, can_read=True, provider=provider)


def _file_signature(path):
    info = path.stat()
    if not stat.S_ISREG(info.st_mode):
        raise ValueError('Expected a regular file for the group route')
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_mode


def _policy(home, room, journal, manifest, members=None):
    by_name = None
    cache = {}

    def policy(requested_room, name):
        nonlocal by_name
        if requested_room != room:
            return None
        if by_name is None:
            roster = members if members is not None else _manifest_data(journal, manifest, room)
            by_name = {alias: (provider, Path(ca)) for alias, provider, ca in roster}
        if name not in by_name or name in cache and cache[name] is None:
            return None
        provider, ca = by_name[name]
        try:
            pair = _pair_path(home, name)
            if _is_reparse(pair):
                raise ValueError('Pairing must not be a link')
            signature = _file_signature(pair), _file_signature(ca)
            if name in cache:
                if cache[name][0] == signature:
                    return cache[name][1]
                raise ValueError('Group route changed during the command')
            endpoint = _endpoint(pair, provider, ca)
            if signature == (_file_signature(pair), _file_signature(ca)):
                cache[name] = signature, endpoint
                return endpoint
        except (OSError, ValueError, TypeError, KeyError):
            pass
        cache[name] = None
        return None

    return policy


def _create(args, room, journal, manifest, home, host):
    if args.text_only_verified is not True:
        raise ValueError('Confirm a fresh text-only route and group exchange permission')
    members = _member_specs(args.members)
    names = tuple(member[0] for member in members)
    policy = _policy(home, room, journal, manifest, members)
    endpoints = [policy(room, name) for name in names]
    if any(endpoint is None for endpoint in endpoints):
        raise PermissionError('Each member needs a completed group pairing and explicit CA')
    if len({endpoint.pairing_id for endpoint in endpoints}) != len(names):
        raise ValueError('Duplicate pairing in group roster')
    instance = (Room.initialize_network(journal, policy=policy, **host)
                if not journal.exists()
                else Room.open_network(journal, policy=policy, **host))
    instance.create(host['owner'], room, topic=args.topic, members=names,
                    rounds=args.rounds, ttl=args.ttl,
                    manifest={'members': members, 'text_only_verified': True})
    return {'room': room, 'state': 'created'}


class GroupChatServer:
    def __init__(self, args, home, journal, host):
        if args.text_only_verified is not True:
            raise ValueError('Confirm a fresh text-only route and group exchange permission')
        if not 1 <= args.rounds <= 3 or not 1 <= args.ttl <= 300:
            raise ValueError('Group chat requires 1 to 3 rounds and a TTL of 1 to 300 seconds')
        self.home, self.journal = home, journal
        self.owner, self.label = host['owner'], args.label
        self.members = _member_specs(args.members)
        self.rounds, self.ttl = args.rounds, args.ttl
        self._discussing = threading.Lock()
        self._policy_lock = threading.Lock()
        self._policies = {}
        open_room = Room.open_network if journal.exists() else Room.initialize_network
        self.room = open_room(journal, policy=self._member_policy, **host)

    def _member_policy(self, room, name):
        with self._policy_lock:
            policy, _ = self._policies.get(room, (None, 0))
        return None if policy is None else policy(room, name)

    @contextmanager
    def _policy_scope(self, room):
        with self._policy_lock:
            policy, users = self._policies.get(room, (None, 0))
            if policy is None:
                policy = _policy(self.home, room, self.journal, None, self.members)
            self._policies[room] = policy, users + 1
        try:
            yield
        finally:
            with self._policy_lock:
                _, users = self._policies[room]
                if users == 1:
                    del self._policies[room]
                else:
                    self._policies[room] = policy, users - 1

    def _operate(self, tool, room, topic):
        config = self.room.configuration(self.owner, room)
        # A committed local stop is the recovery control for an existing
        # room.  It must remain available after a roster/config change.
        if tool == 'stop_group':
            if config is None:
                return {'status': 'not_found'}, True
            return self.room.stop(self.owner, room), False
        if config is not None:
            saved_topic, rounds, members = config
            if (rounds != self.rounds or members != self.members
                    or (topic is not None and topic != saved_topic)):
                return {'status': 'request_mismatch'}, True
        elif tool != 'discuss_group':
            return {'status': 'not_found'}, True
        if tool == 'group_status':
            return self.room.run_status(self.owner, room), False
        if config is None:
            try:
                self.room.create(self.owner, room, topic=topic, members=tuple(member[0] for member in self.members),
                                 rounds=self.rounds, ttl=self.ttl,
                                 manifest={'members': self.members, 'text_only_verified': True})
            except RoomClockUnavailable:
                return {'room': room, 'run_state': 'blocked', 'reason': 'clock_unavailable'}, False
        return self.room.run(self.owner, room), False

    def _dispatch(self, tool, request_id, topic):
        discussing = tool == 'discuss_group'
        if discussing and not self._discussing.acquire(blocking=False):
            return {'status': 'busy'}, True
        try:
            room = str(uuid5(_REQUEST_NAMESPACE, request_id))
            with self._policy_scope(room):
                return self._operate(tool, room, topic)
        finally:
            if discussing:
                self._discussing.release()

    async def tools(self, ctx, params):
        import mcp.types as types

        return types.ListToolsResult(tools=[
            types.Tool(name=name, description=description, input_schema={
                'type': 'object', 'required': list(fields), 'additionalProperties': False,
                'properties': {
                    field: ({'type': 'string', 'pattern': REQUEST_ID.pattern} if field == 'request_id'
                            else {'type': 'string', 'minLength': 1, 'maxLength': 2048})
                    for field in fields
                },
            }) for name, (description, fields) in _GROUP_TOOLS.items()
        ])

    async def call(self, ctx, params):
        arguments = params.arguments
        tool = _GROUP_TOOLS.get(params.name)
        if tool is None or not _valid_arguments(arguments, tool[1]):
            return _result({'status': 'invalid_arguments'}, error=True)
        request_id, topic = arguments['request_id'], arguments.get('topic')
        if (not isinstance(request_id, str) or not REQUEST_ID.fullmatch(request_id)
                or (params.name == 'discuss_group' and (not isinstance(topic, str) or not topic.strip()
                    or len(topic.encode('utf-8', errors='surrogatepass')) > 2048
                    or any('\ud800' <= char <= '\udfff' for char in topic)))):
            return _result({'status': 'invalid_arguments'}, error=True)
        try:
            payload, error = await asyncio.to_thread(self._dispatch, params.name, request_id, topic)
        except Exception as failure:
            return _result(_error(failure), error=True)
        return _result(payload, error=error)

    async def serve(self):
        await _serve_stdio(self.label, self.tools, self.call)


def run(args):
    """Execute a registered group command and return JSON-compatible data."""
    action = args.group_action
    if action not in {'prepare', 'create', 'advance', 'run', 'status', 'leave', 'stop', 'chat'}:
        raise ValueError('Unknown group command')
    if action == 'prepare':
        _private_home(args.home, create=True, configure=True)
        return {'home': str(Path(args.home).absolute()), 'state': 'prepared'}
    room = None if action == 'chat' else _canonical_uuid(args.id)
    member = _alias(args.name) if action == 'leave' else None
    home = _private_home(args.home)
    with _lock_home(home):
        return _run_locked(args, action, home, room, member)


def _run_locked(args, action, home, room, member):
    journal = home / 'group.sqlite'
    if _is_reparse(journal):
        raise PermissionError('Group journal must not be a link')
    owner = object()
    host = dict(owner=owner, host_binding=f'chat:{os.path.normcase(home)}',
                trusted_clock=trusted_clock)
    if action == 'chat':
        if getattr(args, 'agent', 'default') != 'default':
            raise ValueError('Select group chat members with --member, not --agent')
        asyncio.run(GroupChatServer(args, home, journal, host).serve())
        return None
    manifest = home / f'group-{room}.roster'
    if action == 'create':
        return _create(args, room, journal, manifest, home, host)
    if not journal.is_file():
        raise ValueError('Unknown group in this home')
    _manifest_data(journal, manifest, room)
    instance = Room.open_network(journal, policy=_policy(home, room, journal, manifest), **host)
    if action == 'advance':
        return instance.advance(owner, room)
    if action == 'run':
        return instance.run(owner, room)
    if action == 'status':
        return instance.transcript(owner, room)
    if action == 'leave':
        return instance.leave(owner, room, member)
    return instance.stop(owner, room)


__all__ = ['register', 'run']
