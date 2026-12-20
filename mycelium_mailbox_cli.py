"""Operator provisioning and one-shot delivery of already encrypted envelopes."""
import json
import sqlite3
from contextlib import closing
from pathlib import Path

import mycelium_credentials as credentials
from mycelium_enrollment import rpc_client
from mycelium_mailbox_v2 import MailboxRouteV2Relay, MailboxRouteV2Inbox, MAX_ITEM_CIPHERTEXT
from mycelium_mailbox_sender import MailboxRouteV2Sender
from mycelium_mailbox_worker import MailboxDeliveryWorkerV2
from mycelium_store import Journal


def register(sub):
    mail = sub.add_parser('mail', help='Manage opaque offline delivery via a dedicated relay')
    actions = mail.add_subparsers(dest='action', required=True)
    bind = actions.add_parser('bind', help='Create a route on the relay and return its descriptor')
    for key in ('sender_principal', 'recipient_principal', 'recipient_id', 'destination', 'receiver_epoch'):
        bind.add_argument(key)
    for name in ('describe', 'revoke'):
        actions.add_parser(name).add_argument('binding_id')
    for name in ('put', 'resume', 'poll', 'revoke-local'):
        cmd = actions.add_parser(name)
        cmd.add_argument('descriptor', type=Path)
        cmd.add_argument('--ca', type=Path)
        if name in ('put', 'resume'):
            cmd.add_argument('operation_id')
        if name == 'put':
            cmd.add_argument('ciphertext', type=Path, help='Externally encrypted file, up to 46 KiB')
            cmd.add_argument('expires_at', type=float, help='Absolute Unix time, up to 300 seconds ahead')


def run(args):
    db = args.home / 'journal.sqlite'
    with closing(sqlite3.connect(db.resolve().as_uri() + '?mode=ro', uri=True)) as conn:
        epoch, profile = conn.execute('SELECT epoch,profile FROM identity').fetchone()
    journal = Journal(db, epoch, profile)
    if args.action in ('bind', 'describe', 'revoke'):
        relay = MailboxRouteV2Relay(journal)
        if args.action == 'bind':
            return relay.create_route(args.sender_principal, args.recipient_principal,
                                      args.recipient_id, args.destination, args.receiver_epoch)
        if args.action == 'describe':
            return relay.descriptor(args.binding_id)
        relay.revoke(args.binding_id)
        return {'revoked': args.binding_id}
    route = json.loads(args.descriptor.read_text('utf-8-sig'))
    MailboxRouteV2Inbox._validate_descriptor(route)
    identity = route['relay_identity']
    if args.action == 'revoke-local':
        inbox = MailboxRouteV2Inbox(journal, identity)
        inbox.install_descriptor(route)
        inbox.revoke(route['binding_id'])
        return {'revoked': route['binding_id']}
    record = args.home / 'peer'
    paired = credentials.load(record)['receipt']
    role = 'mailbox.read' if args.action == 'poll' else 'mailbox.write'
    if paired['profile'] != identity or paired['capabilities'] != [role, 'status.read']:
        raise ValueError('Use the dedicated pairing for this route and role')
    client = rpc_client(record, ca_file=args.ca)
    if args.action == 'poll':
        result = MailboxDeliveryWorkerV2(journal, client, identity, route).poll_once()
        if result is None:
            return {'status': 'empty'}
        return dict(result['ack'], operation_id=result['envelope']['operation_id'])
    sender = MailboxRouteV2Sender(journal, client, route, paired['principal'])
    if args.action == 'put':
        with args.ciphertext.open('rb') as stream:
            data = stream.read(MAX_ITEM_CIPHERTEXT + 1)
        row = sender.put(args.operation_id, data, args.expires_at)
    else:
        row = sender.resume(args.operation_id)
    return {k: row[k] for k in ('binding_id', 'operation_id', 'state', 'mailbox_id', 'envelope_digest')}
