"""Direct MYCELIUM pairing, discovery and consultation for an existing Hermes listener."""
import argparse
import getpass
import hashlib
import http.client
import json
import os
import re
import shutil
import socket
import ssl
import stat
import sys
import threading
import time
from pathlib import Path
from uuid import NAMESPACE_URL, uuid4, uuid5

import mycelium_enrollment as enrollment
import mycelium_credentials as credentials
import mycelium_harness
from mycelium_hermes import HermesAdapter
from mycelium_node import MyceliumNode, make_server
from mycelium_outbox import Outbox, Route
from mycelium_pull import PullStore
from mycelium_pairing import MAILBOX_ROLES, PairingStore, validate_endpoint
from mycelium_protocol import PROFILE, RpcError
from mycelium_pull_client import PullClient
from mycelium_mailbox import MailboxStore
from mycelium_mailbox_v2 import MailboxRouteV2Relay
from mycelium_store import Journal


def write_invite(store, endpoint, fingerprint, path, allow):
    if path.exists():
        raise FileExistsError('Invitation file already exists. Choose a new name or restart serve without --invite and --allow.')
    invite = store.create_invite(endpoint, fingerprint, allow + ['status.read'])
    try:
        with open(path, 'x', encoding='utf-8',
                  opener=lambda name, flags: os.open(name, flags, 0o600)) as stream:
            json.dump(dict(invite=invite.public(), secret=invite.secret), stream)
    except BaseException as file_error:
        try:
            store.revoke(invite.pairing_id)
        except Exception as revoke_error:
            raise OSError(
                f'Invitation file failed ({type(file_error).__name__}: {file_error}); '
                f'pairing {invite.pairing_id} could not be revoked '
                f'({type(revoke_error).__name__}: {revoke_error})'
            ) from revoke_error
        raise
    return invite.public()


def serve(store, endpoint, fingerprint, tls, bind, adapter, *, invite_path=None, allow=None,
          network=False, group_enabled=False, mailbox_store=None, mailbox_v2_relay=None,
          relay_only=False):
    parts = validate_endpoint(endpoint)
    if network:
        if relay_only:
            raise ValueError('Relay-only mode uses a paired relay Journal, not an S3e receiver')
        from mycelium_s3e_receiver import ReceiverNode
        if store.journal.group_enabled != (group_enabled is True):
            raise PermissionError('Network receiver and runtime group mode must match')
        node = ReceiverNode(store.journal, adapter, pairing=store)
    else:
        node = MyceliumNode(store.journal, {}, adapter, profile=store.journal.profile,
                            pairing=store, pull_store=None if relay_only else PullStore(store.journal),
                            mailbox_store=mailbox_store, mailbox_v2_relay=mailbox_v2_relay,
                            relay_only=relay_only)
    service = enrollment.EnrollmentService(store, endpoint, fingerprint)
    with make_server(node, parts.port or 443, enrollment=service, tls=tls, host=bind) as server:
        if invite_path is not None:
            public = write_invite(store, endpoint, fingerprint, invite_path, allow)
            print('Invitation ready:', invite_path, 'pairing_id:', public['pairing_id'], flush=True)
        worker = threading.Thread(target=node.run, daemon=True)
        worker.start()
        print('MYCELIUM ready', flush=True)
        try:
            server.serve_forever()
        finally:
            node.close()
            worker.join()


def receiver(args):
    import sqlite3
    from mycelium_boot import trusted_clock
    from mycelium_s3e_receiver import ReceiverJournal
    # Receiver subcommands such as result/queue do not expose --network in
    # their parser.  Treat the omitted flag as the ordinary receiver mode.
    network = getattr(args, 'network', False)
    db = args.home / ('network.sqlite' if network else 'journal.sqlite')
    network_allow = getattr(args, 'allow', None)
    enabled = getattr(args, 'group_enabled', False) is True
    group_invite = 'group.consult' in (network_allow or ())
    if (enabled or group_invite) and not network:
        raise ValueError('Group mode requires --network')
    if args.cmd == 'serve' and (enabled and args.minimax or group_invite and not enabled):
        raise ValueError('Group invitations require --group-enabled and a text-only Hermes receiver')
    if network and network_allow is not None and set(network_allow) not in ({'consult'}, {'consult', 'group.consult'}):
        raise ValueError('Network receivers use dedicated consult invitations')
    if args.cmd == 'init':
        if not PROFILE.fullmatch(args.profile):
            raise ValueError('Expected node/profile')
        if network:
            journal = ReceiverJournal.initialize(db, uuid4().hex, args.profile, trusted_clock=trusted_clock,
                                                 group_enabled=enabled)
        else:
            journal = Journal.initialize(db, uuid4().hex, args.profile)
            PairingStore.install(journal)
        return {'profile': journal.profile, 'epoch': journal.epoch}
    from contextlib import closing
    with closing(sqlite3.connect(db.resolve().as_uri() + '?mode=ro', uri=True)) as connection:
        epoch, profile = connection.execute('SELECT epoch,profile FROM identity').fetchone()
        if (connection.execute("SELECT 1 FROM sqlite_master WHERE name='mailbox_v2_bindings'").fetchone()
                and ((args.cmd == 'serve' and not getattr(args, 'relay_only', False))
                     or args.cmd in ('queue', 'result')
                     or (args.cmd == 'invite' and not MAILBOX_ROLES.intersection(args.allow)))):
            raise ValueError('Dedicated mailbox relay journal')
    journal = (ReceiverJournal(db, epoch, profile, trusted_clock=trusted_clock,
                               group_enabled=enabled or group_invite) if network
               else Journal(db, epoch, profile))
    store = PairingStore(journal)
    if args.cmd == 'revoke':
        store.revoke(args.id)
        return {'revoked': args.id}
    if args.cmd == 'result':
        return PullStore(store.journal).owner_status(args.id)
    if args.cmd == 'queue':
        pull_store = PullStore(store.journal)
        return pull_store.enqueue(args.id, args.destination, args.receiver_epoch,
                                  args.text, ttl=args.ttl)
    der = ssl.PEM_cert_to_DER_cert(args.cert.read_text('ascii').split('-----END CERTIFICATE-----')[0]
                                    + '-----END CERTIFICATE-----')
    pin = 'sha256:' + hashlib.sha256(der).hexdigest()
    if args.cmd == 'invite':
        if 'consult' in args.allow and not args.text_only_verified:
            raise ValueError('Verify the text-only Hermes profile before granting consult')
        if 'group.consult' in args.allow and 'consult' not in args.allow:
            raise ValueError('Group consultation requires the consult capability')
        return write_invite(store, args.endpoint, pin, args.file, args.allow)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(args.cert, args.key)
    relay_only = bool(getattr(args, 'relay_only', False))
    if relay_only:
        if not getattr(args, 'mailbox_v2', False) or network:
            raise ValueError('Relay-only mode requires --mailbox-v2 on a paired relay Journal')
        adapter = None
    elif getattr(args, 'harness', None):
        if network or enabled or getattr(args, 'mailbox', False) or getattr(args, 'mailbox_v2', False):
            raise ValueError('--harness is local paired mode; network/group/mailbox modes are separate')
        exe = getattr(args, 'harness_exe', None)
        if exe is None or not exe.is_absolute() or not exe.is_file():
            raise ValueError('--harness requires an existing absolute --harness-exe')
        from mycelium_backends import StrictCliAdapter
        adapter = StrictCliAdapter(exe, tuple(args.harness_arg), timeout=10)
    elif args.minimax:
        from mycelium_minimax import MiniMaxAdapter
        if not network:
            raise ValueError('Select a dedicated --network receiver for MiniMax')
        config = json.loads(args.minimax.read_text('utf-8-sig'))
        if not isinstance(config, dict) or set(config) != {'node','cli','data_dir','provider','model'}:
            raise ValueError('Expected MiniMax node, cli, data_dir, provider, model')
        adapter = MiniMaxAdapter(**config, clock=journal.effective_now)
    else:
        token = os.environ.get('MYCELIUM_HERMES_TOKEN') or getpass.getpass('Hermes A2A token: ')
        adapter = HermesAdapter(args.hermes, token)
    mailbox_store = MailboxStore.install(store.journal) if getattr(args, 'mailbox', False) else None
    mailbox_v2_relay = (MailboxRouteV2Relay.install(store.journal)
                        if getattr(args, 'mailbox_v2', False) else None)
    return serve(store, args.endpoint, pin, tls, args.bind, adapter,
                 invite_path=args.invite, allow=args.allow, network=network,
                 group_enabled=enabled, mailbox_store=mailbox_store, mailbox_v2_relay=mailbox_v2_relay,
                 relay_only=relay_only)


def outbound(args):
    record = args.home / 'peer'
    saved = credentials.load(record)
    receipt = saved.get('receipt', {})
    if receipt.get('capabilities') != ['pull', 'status.read']:
        raise ValueError('Join with a dedicated pull invitation first')
    rpc = enrollment.rpc_client(record, ca_file=getattr(args, 'ca', None))
    if args.cmd == 'pull-status':
        return rpc.call('PullStatus', {'operation_id': args.id})
    path = args.home / 'desktop.sqlite'
    if args.cmd == 'pull-init':
        if not PROFILE.fullmatch(args.profile):
            raise ValueError('Expected node/profile')
        journal = Journal.initialize(path, uuid4().hex, args.profile)
        return dict(pairing_id=receipt['pairing_id'], destination=journal.profile, receiver_epoch=journal.epoch)
    if args.id != receipt['pairing_id']:
        raise ValueError('Confirm the pairing ID from pull-init')
    import sqlite3
    from contextlib import closing
    with closing(sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True)) as db:
        epoch, profile = db.execute('SELECT epoch,profile FROM identity').fetchone()
    journal = Journal(path, epoch, profile)
    token = os.environ.get('MYCELIUM_HERMES_TOKEN') or getpass.getpass('Hermes A2A token: ')
    adapter = HermesAdapter(args.hermes, token)
    node = MyceliumNode(journal, {'local': uuid4().hex}, adapter, profile=profile)
    client = PullClient(node, rpc, args.id, receipt['receiver_epoch'], args.hermes)
    try:
        retry = 1
        while True:
            try:
                result = client.poll_once()
                retry = 1
                if result and args.once:
                    return result
                if result:
                    print(json.dumps({k: result[k] for k in ('operation_id','task_id','state')}), flush=True)
                time.sleep(.5)
            except OSError:
                print('Connection unavailable; retrying', file=sys.stderr, flush=True)
                time.sleep(retry)
                retry = min(10, retry * 2)
            except RpcError as exc:
                if exc.code != -32010:
                    raise
                time.sleep(.5)
    finally:
        node.close()


def sender(args):
    record = args.home / 'peer'
    if args.cmd == 'join':
        data = json.loads(args.file.read_text('utf-8'))
        return enrollment.connect(record, data['invite'], data['secret'], args.name,
                                  args.allow + ['status.read'], ca_file=args.ca)
    if args.cmd in ('status', 'receipt', 'preview', 'reject'):
        # A status check must never finish a pending enrollment or run the outbox.
        if not record.is_file():
            raise ValueError('No pairing here. Run discover to choose an agent.')
        saved = credentials.load(record)
        if 'receipt' not in saved or not (args.home / 'outbox.sqlite').is_file():
            raise ValueError('No local consultation for this agent')
        receipt = saved['receipt']
    elif args.cmd == 'first':
        receipt = args.receipt
    else:
        receipt = enrollment.resume(record, ca_file=args.ca)
    if args.cmd == 'agents':
        return receipt
    db = args.home / 'outbox.sqlite'
    client = enrollment.rpc_client(record, ca_file=args.ca)
    route = Route(client, receipt['pairing_id'])
    initialize = Outbox if db.exists() else Outbox.initialize
    box = initialize(db, receipt['pairing_id'], principal=receipt['principal'], route=route)
    if args.cmd in ('preview', 'reject'):
        preview = box.preview(args.id)
        if preview is None:
            raise ValueError('Unknown local operation for this agent')
        if args.cmd == 'reject':
            if box.reject(args.id, f'local:{getpass.getuser()}')['approval_state'] != 'rejected':
                raise ValueError('Only a prepared operation can be rejected')
            return box.preview(args.id)
        return preview
    if args.cmd in ('status', 'receipt'):
        row, task = box.status(args.id)
        if not row:
            raise ValueError('Unknown local operation for this agent')
        info = {key: row[key] for key in ('operation_id', 'task_id', 'destination',
                                          'state', 'remote_state', 'send_attempts')}
        if args.cmd == 'receipt':
            info['task'] = task
        return info
    if args.cmd in ('ask', 'first'):
        if 'consult' not in receipt['capabilities']:
            raise ValueError('Consultation not granted')
        profile = receipt['profile']
        operation = None
        request = getattr(args, 'request_id', None)
        if request is not None:
            if not isinstance(request, str) or not re.fullmatch('[a-zA-Z0-9_-]{1,64}', request):
                raise ValueError('Invalid request ID')
            pairing = receipt['pairing_id']
            operation = pairing + ':' + str(uuid5(NAMESPACE_URL, f'mycelium:ask:{pairing}:{request}'))
        if args.cmd == 'first':
            pairing = receipt['pairing_id']
            operation = pairing + ':' + str(uuid5(NAMESPACE_URL, 'mycelium:first:' + pairing))
        existing = box.get(operation) if operation else None
        if existing:
            if request and existing['text'] != args.text:
                raise ValueError('Request ID already used for a different question')
            if existing['text'] != args.text:
                raise ValueError('This profile already has a first question. Use ask for a new question.')
        else:
            operation = box.prepare(profile, 'consult', args.text, int(time.time()) + 180,
                                    receiver_epoch=receipt['receiver_epoch'], operation_id=operation,
                                    send_grant=box.grant(profile, 'consult'),
                                    read_grant=box.grant(profile, 'status.read'))['operation_id']
        # Invoking the local ask/first command is the operator's explicit approval
        # of this exact prepared payload. The actor is only a local audit label;
        # credentials and provider secrets never enter the approval record.
        # A direct CLI invocation is the operator's explicit approval. MCP
        # callers set operator_approved=False and receive a prepared preview.
        if getattr(args, 'operator_approved', True):
            if not existing or existing['approval_state'] != 'consumed':
                box.approve(operation, f'local:{getpass.getuser()}')
        else:
            preview = box.preview(operation)
            return dict(preview, approval_required=preview['approval_state'] == 'prepared')
        print('operation_id:', operation, file=sys.stderr, flush=True)
    elif args.cmd == 'approve':
        operation = args.id
        if not box.get(operation):
            raise ValueError('Unknown local operation')
        box.approve(operation, f'local:{getpass.getuser()}', expected_digest=getattr(args, 'digest', None))
    else:
        operation = args.id
        if not box.get(operation):
            raise ValueError('Unknown local operation')
    stop = threading.Event()
    worker = threading.Thread(target=box.run, args=(stop,))
    worker.start()
    try:
        until = time.monotonic() + 180
        while time.monotonic() < until:
            row = box.get(operation)
            terminal = row['state'] in {'denied', 'expired', 'revoked'}
            if row['task_id'] or (terminal and row['send_attempts']):
                try:
                    row, task = box.status(operation)
                except OSError:
                    time.sleep(1)
                    continue
                if task and row['remote_state'] in {'TASK_STATE_COMPLETED', 'TASK_STATE_FAILED', 'TASK_STATE_CANCELED'}:
                    return task
                terminal = terminal and not task
            if terminal:
                return {'operation_id': operation, 'state': row['state']}
            time.sleep(.5)
        return {'operation_id': operation, 'state': 'pending'}
    finally:
        stop.set()
        worker.join()


def doctor(home, ca, *, check_only=False):
    """Local executable hints are not authenticated peers."""
    tools = [name for name in ('hermes', 'codex', 'claude', 'tailscale') if shutil.which(name)]
    record = home / 'peer'
    result = {'local_commands': tools}
    if not record.exists():
        return dict(result, state='not_paired', next='join INVITE --allow consult')
    try:
        if check_only and 'receipt' not in credentials.load(record):
            return dict(result, state='pending', next='Run doctor for this agent')
        receipt = enrollment.resume(record, ca_file=ca)
    except ssl.SSLError:
        return dict(result, state='tls_error', next='Check the certificate and --ca')
    except PermissionError as error:
        if str(error) != 'Pairing rejected':
            raise
        return dict(result, state='access_denied', next='Check the invitation or access with the host')
    except socket.gaierror:
        return dict(result, state='dns_error', next='Check the host name and private network, then retry doctor')
    except (ConnectionError, TimeoutError):
        return dict(result, state='unreachable', next='Check the private network and receiver, then retry doctor')
    except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException):
        return dict(result, state='check_failed', next='Check the pairing record, network and --ca')
    return dict(result, state='paired', profile=receipt['profile'], capabilities=receipt['capabilities'],
                next='ask TEXT' if 'consult' in receipt['capabilities'] else 'agents')


ALIAS = re.compile('[a-z0-9][a-z0-9_-]{0,47}')


def _result_exit_code(value):
    return int(isinstance(value, dict) and value.get('state') in {
        'test_failed', 'inactive', 'missing', 'conflict', 'disabled', 'filtered'})


def agent_home(home, alias):
    if alias == 'default':
        return home
    if not ALIAS.fullmatch(alias):
        raise ValueError('Use lowercase letters, digits, _ or - for the agent name')
    path = home / ('agent-' + alias)
    if path.is_symlink() or (path.exists() and
            getattr(path.lstat(), 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise ValueError('Agent directories must be local directories, not links')
    return path


def discover(home, ca):
    agents = []
    aliases = ['default'] + sorted(p.name[6:] for p in home.glob('agent-*')
                                   if ALIAS.fullmatch(p.name[6:]) and p.name != 'agent-default')
    for alias in aliases:
        try:
            location = agent_home(home, alias)
            if not (location / 'peer').is_file():
                continue
            check = doctor(location, ca, check_only=True)
            check.pop('local_commands', None)
        except (OSError, ValueError):
            check = dict(state='check_failed')
        agents.append(dict(agent=alias, **check))
    return {'agents': agents}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--home', type=Path, default=Path.home() / '.mycelium')
    parser.add_argument('--agent', default='default', help='Local name for this connection (see discover)')
    sub = parser.add_subparsers(dest='cmd', required=True)
    init = sub.add_parser('init')
    init.add_argument('profile')
    revoke = sub.add_parser('revoke')
    revoke.add_argument('id')
    sub.add_parser('result', help='Read a queued operation on this server').add_argument('id')
    sub.add_parser('pull-init', help='Create a desktop identity').add_argument('profile')
    poll = sub.add_parser('poll', help='Receive consultations over outbound HTTPS')
    poll.add_argument('id', help='pairing_id from pull-init')
    poll.add_argument('--hermes', required=True)
    poll.add_argument('--text-only-verified', action='store_true', required=True)
    poll.add_argument('--once', action='store_true', help='Exit after the first terminal receipt')
    poll.add_argument('--ca', type=Path)
    pull_status = sub.add_parser('pull-status')
    pull_status.add_argument('id')
    pull_status.add_argument('--ca', type=Path)
    queue = sub.add_parser('queue', help='Queue one outbound-only desktop consultation')
    queue.add_argument('id', help='pairing_id')
    queue.add_argument('destination')
    queue.add_argument('receiver_epoch')
    queue.add_argument('text')
    queue.add_argument('--ttl', type=int, default=180)
    serve_cmd = sub.add_parser('serve')
    invite = sub.add_parser('invite')
    invite.add_argument('--text-only-verified', action='store_true',
                        help='Operator has verified Hermes A2A runs without tools or shared context')
    serve_cmd.add_argument('--text-only-verified', action='store_true',
                           help='Use only a verified isolated, text-only A2A profile')
    for command in (serve_cmd, invite):
        command.add_argument('endpoint')
        command.add_argument('--cert', type=Path, required=True)
    serve_cmd.add_argument('--key', type=Path, required=True)
    for cmd in (init, serve_cmd, invite, revoke):
        cmd.add_argument('--network', action='store_true', help='Use a dedicated paired network receiver')
    backend = serve_cmd.add_mutually_exclusive_group(required=True)
    backend.add_argument('--hermes')
    backend.add_argument('--minimax', type=Path, help='Private MiniMax route JSON; requires --network')
    backend.add_argument('--harness', choices=sorted(mycelium_harness.PROFILE_REGISTRY),
                         help='Paired local harness profile; requires --harness-exe')
    backend.add_argument('--relay-only', action='store_true',
                         help='Expose only MailboxRoute v2; never accepts or runs native tasks')
    serve_cmd.add_argument('--bind', default='127.0.0.1')
    serve_cmd.add_argument('--harness-exe', type=Path,
                           help='Absolute trusted executable for --harness (no shell)')
    serve_cmd.add_argument('--harness-arg', action='append', default=[],
                           help='Fixed argument for --harness-exe; repeatable')
    for command in (init, serve_cmd):
        command.add_argument('--group-enabled', action='store_true', default=None,
                             help='Enable dedicated group-turn admission on a network receiver')
    serve_cmd.add_argument('--invite', type=Path, help='Create a new invitation file on startup')
    serve_cmd.add_argument('--mailbox', action='store_true',
                           help='Enable inert mailbox RPC storage on this paired relay journal')
    serve_cmd.add_argument('--mailbox-v2', action='store_true',
                           help='Enable MailboxRoute v2 RPC storage on this paired relay journal')
    serve_cmd.add_argument('--allow', action='append', choices=['consult', 'group.consult', 'message', 'pull', *sorted(MAILBOX_ROLES)])
    join = sub.add_parser('join')
    join.add_argument('--name', default='desktop')
    join.add_argument('--ask', metavar='TEXT', help='Ask the paired profile after joining')
    for command in (invite, join):
        command.add_argument('file', type=Path)
        command.add_argument('--allow', action='append',
                             choices=['consult', 'group.consult', 'message', 'pull', *sorted(MAILBOX_ROLES)], required=True)
    ask = sub.add_parser('ask')
    ask.add_argument('text')
    ask.add_argument('--request-id', help='Reuse this ID with identical text to resume after a disconnect')
    approve = sub.add_parser('approve', help='Approve one prepared operation and dispatch it')
    approve.add_argument('id')
    approve.add_argument('--digest', help='Require the digest returned by preview')
    for action in ('preview', 'reject'):
        draft = sub.add_parser(action, help=action.capitalize() + ' a local draft without sending')
        draft.add_argument('id')
        draft.add_argument('--ca', type=Path)
    follow = sub.add_parser('follow')
    follow.add_argument('id')
    status = sub.add_parser('status', help='Check one operation without sending')
    detail = sub.add_parser('receipt', help='Read one operation including the answer')
    status.add_argument('id')
    detail.add_argument('id')
    listing = sub.add_parser('discover', help='Check saved agents in this home')
    for command in (ask, approve, follow, join, status, detail, listing, sub.add_parser('agents'), sub.add_parser('doctor')):
        command.add_argument('--ca', type=Path)
    harness = sub.add_parser('harness', help='Inspect declarative native harness profiles')
    harness_sub = harness.add_subparsers(dest='harness_cmd', required=True)
    harness_sub.add_parser('list', help='List registered harness profiles')
    harness_doctor = harness_sub.add_parser('doctor', help='Read-only local profile doctor')
    harness_doctor.add_argument('profile')
    harness_doctor.add_argument('--root', type=Path,
                                help='Synthetic HOME used for config-path checks')
    harness_probe = harness_sub.add_parser('probe', help='Create synthetic conformance evidence')
    harness_probe.add_argument('profile')
    harness_probe.add_argument('--root', type=Path)
    harness_probe.add_argument('--ttl', type=int, default=3600)
    harness_probe.add_argument('--synthetic', action='store_true', required=True)
    harness_install = harness_sub.add_parser('install', help='Install a MYCELIUM descriptor under --home')
    harness_install.add_argument('profile')
    harness_inventory = harness_sub.add_parser('inventory', help='Stat-only matrix for all profiles')
    harness_inventory.add_argument('--root', type=Path)
    harness_handoff = harness_sub.add_parser('handoff', help='Create an agent-led setup handoff without changing vendor state')
    harness_handoff.add_argument('profile', nargs='?', help='Profile to cover; omit for the complete registry')
    harness_handoff.add_argument('--root', type=Path,
                                 help='Synthetic HOME used for stat-only config-path checks')
    harness_handoff.add_argument('--format', choices=('json', 'markdown'), default='json')
    harness_report = harness_sub.add_parser('report', help='Validate and persist an agent setup report')
    harness_report.add_argument('file', type=Path)
    import mycelium_chat
    import mycelium_group_cli
    import mycelium_hermes_mcp
    mycelium_group_cli.register(sub)
    mycelium_chat.register(sub)
    mycelium_hermes_mcp.register(sub)
    import mycelium_mailbox_cli
    mycelium_mailbox_cli.register(sub)
    args = parser.parse_args(argv)
    if args.cmd == 'harness':
        import mycelium_setup
        if args.harness_cmd == 'list':
            return mycelium_harness.list_profiles()
        if args.harness_cmd == 'inventory':
            return mycelium_harness.inventory_profiles(root=args.root, state_root=args.home)
        if args.harness_cmd == 'probe':
            return mycelium_harness.probe_profile(args.profile, root=args.root, state_root=args.home,
                                                  ttl=args.ttl, synthetic=args.synthetic)
        if args.harness_cmd == 'install':
            return mycelium_harness.install_descriptor(args.profile, args.home)
        if args.harness_cmd == 'handoff':
            payload, path = mycelium_setup.create_handoff(
                args.profile,
                root=args.root,
                state_root=args.home,
            )
            if args.format == 'markdown':
                return mycelium_setup.render_markdown(payload)
            return dict(payload, storage_path=str(path))
        if args.harness_cmd == 'report':
            report = json.loads(args.file.read_text(encoding='utf-8'))
            return mycelium_setup.persist_report(report, state_root=args.home)
        try:
            return mycelium_harness.doctor_profile(
                args.profile,
                root=args.root,
                state_root=args.home,
            )
        except mycelium_harness.UnknownHarnessProfile as error:
            parser.error(str(error))
    if args.cmd == 'mail':
        args.home = agent_home(args.home, args.agent)
        return mycelium_mailbox_cli.run(args)
    if args.cmd == 'serve':
        if args.harness and (args.bind != '127.0.0.1' or args.network or args.group_enabled
                             or args.mailbox or args.mailbox_v2 or set(args.allow or ()) - {'consult'}
                             or validate_endpoint(args.endpoint).hostname != '127.0.0.1'):
            parser.error('--harness requires a dedicated loopback consult endpoint')
        if not args.harness and (args.harness_exe or args.harness_arg):
            parser.error('--harness-exe and --harness-arg require --harness')
        if args.relay_only != args.mailbox_v2 or (args.relay_only and args.mailbox):
            parser.error('Use --relay-only and --mailbox-v2 together without --mailbox')
        if not args.relay_only and not args.text_only_verified:
            parser.error('Native receivers require --text-only-verified')
        if args.allow and args.relay_only != bool(MAILBOX_ROLES.intersection(args.allow)):
            parser.error('Specify a dedicated invitation for the selected runtime')
    if args.cmd == 'serve' and getattr(args, 'network', False) and getattr(args, 'mailbox', False):
        parser.error('--mailbox is not supported with --network until the S3e journal layout is extended')
    if args.cmd == 'serve' and getattr(args, 'network', False) and getattr(args, 'mailbox_v2', False):
        parser.error('--mailbox-v2 is not supported with --network until the S3e journal layout is extended')
    if args.cmd == 'group':
        return mycelium_group_cli.run(args)
    if args.cmd == 'serve' and bool(args.invite) != bool(args.allow):
        parser.error('Use --invite FILE and --allow together on first startup')
    if args.cmd == 'discover':
        return discover(args.home, args.ca)
    if args.cmd in ('install-hermes-mcp', 'doctor-hermes-mcp'):
        return mycelium_hermes_mcp.run(args)
    args.home = agent_home(args.home, args.agent)
    if args.cmd == 'chat':
        return mycelium_chat.run(args)
    if args.cmd == 'doctor':
        return doctor(args.home, args.ca)
    if args.cmd == 'join' and args.ask is not None:
        if 'consult' not in args.allow or not args.ask.strip():
            parser.error('--ask requires --allow consult and a non-empty question')
    if args.cmd in ('join', 'init'):
        args.home.mkdir(mode=0o700, parents=True, exist_ok=True)
    if args.cmd in ('poll', 'pull-init', 'pull-status'):
        return outbound(args)
    if args.cmd in ('serve', 'init', 'invite', 'revoke', 'queue', 'result'):
        return receiver(args)
    if args.cmd == 'join' and args.ask is not None:
        args.receipt = sender(args)
        args.cmd, args.text = 'first', args.ask
    return sender(args)


if __name__ == '__main__':
    try:
        value = main()
        if value is not None:
            if isinstance(value, mycelium_harness.HarnessResult):
                print(mycelium_harness.dumps(value))
            elif isinstance(value, str):
                print(value)
            else:
                print(json.dumps(value, ensure_ascii=False))
            sys.exit(_result_exit_code(value))
    except KeyboardInterrupt:
        sys.exit(130)
    except (OSError, ValueError, KeyError) as error:
        sys.exit(f'MYCELIUM: {error}')
