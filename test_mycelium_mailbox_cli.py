import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from mycelium_mailbox_v2 import MailboxRouteV2Relay
from mycelium_pairing import PairingStore
from mycelium_store import Journal


class MailboxCliContractTests(unittest.TestCase):
    def test_bind_accepts_real_pair_principals_and_returns_descriptor(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            relay_home = root / 'relay'
            sender_home = root / 'sender'
            recipient_home = root / 'recipient'
            relay_epoch = None
            recipient_epoch = None
            for home, profile in ((relay_home, 'relay/vps'),
                                  (sender_home, 'sender/desktop'),
                                  (recipient_home, 'recipient/hermes')):
                result = subprocess.run(
                    [sys.executable, '-B', 'mycelium.py', '--home', str(home),
                     'init', profile],
                    cwd=Path(__file__).parent, capture_output=True, text=True, check=True,
                )
                initialized = json.loads(result.stdout)
                self.assertEqual(initialized['profile'], profile)
                if profile == 'relay/vps':
                    relay_epoch = initialized['epoch']
                if profile == 'recipient/hermes':
                    recipient_epoch = initialized['epoch']
            relay_db = relay_home / 'journal.sqlite'
            journal = Journal(relay_db, relay_epoch, 'relay/vps')
            pairs = PairingStore(journal)
            relay = MailboxRouteV2Relay.install(journal)

            def pair(role):
                capabilities = [role, 'status.read']
                invite = pairs.create_invite(
                    'https://relay.example.test/v1/mycelium/pair',
                    'sha256:' + 'ab' * 32,
                    capabilities,
                )
                return pairs.accept(
                    invite.public(), invite.secret, role,
                    verifier=hashlib.sha256(role.encode()).hexdigest(),
                    requested_capabilities=capabilities,
                )['principal']

            sender = pair('mailbox.write')
            recipient = pair('mailbox.read')
            command = [
                sys.executable, '-B', 'mycelium.py', '--home', str(relay_home),
                'mail', 'bind', sender, recipient, 'recipient/hermes',
                'recipient/hermes', recipient_epoch,
            ]
            result = subprocess.run(command, cwd=Path(__file__).parent,
                                    capture_output=True, text=True, check=True)
            descriptor = json.loads(result.stdout)
            self.assertEqual(descriptor['schema'], 'mycelium.mailbox.route.v2')
            self.assertEqual(descriptor['sender_principal'], sender)
            self.assertEqual(descriptor['destination'], 'recipient/hermes')
            self.assertEqual(descriptor['receiver_epoch'], recipient_epoch)
            self.assertEqual(relay.descriptor(descriptor['binding_id']), descriptor)


if __name__ == '__main__':
    unittest.main()
