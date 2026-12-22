"""Build the portable direct CLI with a strict source allowlist."""
import argparse
import hashlib
from pathlib import Path
import zipfile


MODULES = ('mycelium', 'mycelium_credentials', 'mycelium_enrollment', 'mycelium_pairing',
           'mycelium_store', 'mycelium_outbox', 'mycelium_node', 'mycelium_harness', 'mycelium_setup', 'mycelium_backends',
           'mycelium_protocol', 'mycelium_transport', 'mycelium_pull',
           'mycelium_pull_client', 'mycelium_chat', 'mycelium_group_cli',
           'mycelium_hermes', 'mycelium_hermes_mcp', 'mycelium_room', 'mycelium_boot', 'mycelium_minimax',
           'mycelium_s3e_clock', 'mycelium_s3e_route', 'mycelium_s3e_receiver',
           'mycelium_mailbox', 'mycelium_mailbox_inbox', 'mycelium_mailbox_worker',
           'mycelium_mailbox_v2', 'mycelium_mailbox_sender', 'mycelium_mailbox_cli')


def build(target):
    source = Path(__file__).resolve().parent
    files = {}
    for name in MODULES:
        path = source / (name + '.py')
        if path.is_symlink() or not path.is_file() or path.resolve().parent != source:
            raise ValueError(f'Expected a local source file: {path.name}')
        files[path.name] = path.read_bytes()
    files['__main__.py'] = b"import runpy\nrunpy.run_module('mycelium', run_name='__main__')\n"
    for name, data in files.items():
        compile(data, name, 'exec')
    with zipfile.ZipFile(target, 'x') as package:
        for name, data in sorted(files.items()):
            entry = zipfile.ZipInfo(name)
            entry.create_system = 3  # Stable Unix metadata on every builder.
            entry.external_attr = 0o100644 << 16
            package.writestr(entry, data, compress_type=zipfile.ZIP_DEFLATED)
    return hashlib.sha256(target.read_bytes()).hexdigest()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('target', type=Path)
    print(build(parser.parse_args().target))
