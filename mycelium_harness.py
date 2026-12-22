"""Declarative harness profiles and a read-only local doctor.

The registry is intentionally metadata-first.  A doctor may stat a configured
path and local evidence markers, but it never opens configuration/auth files,
starts a process, installs anything, or performs network I/O.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import time
import tempfile
import stat
from typing import Any, Mapping


STATES = ("discovered", "configured", "paired", "probed", "verified")


class UnknownHarnessProfile(ValueError):
    """Raised when a requested profile is not present in the registry."""


class HarnessResult(dict):
    """Marker used by ``mycelium.py`` for stable CLI serialization."""

    deterministic_json = True


# Keep this data declarative.  ``auth.handles`` contains names only; it never
# contains credential values or a request to read them.
_REGISTRY: dict[str, dict[str, Any]] = {
    "hermes": {
        "protocol": "A2A",
        "direction": "both",
        "launch": {"handles": ["hermes-gateway", "hermes-python"], "commands": ["hermes"]},
        "config": {
            "handles": ["hermes-profile"],
            "paths": ["~/.config/hermes/config.toml", "~/AppData/Local/hermes/.env"],
        },
        "auth": {"handles": ["A2A_PEER_TOKENS", "gateway credential store"]},
        "capability_evidence": [],
        "metadata_only": True,
    },
    "codex": {
        "protocol": "App Server/MCP",
        "direction": "both",
        "launch": {"handles": ["codex-app-server", "codex-mcp"], "commands": ["codex"]},
        "config": {"handles": ["codex-user-config"], "paths": ["~/.codex/config.toml"]},
        "auth": {"handles": ["Codex account session", "RelayHub route"]},
        "capability_evidence": [],
        "metadata_only": True,
    },
    "minimax-code": {
        "protocol": "CLI/MCP/ACP",
        "direction": "both",
        "launch": {"handles": ["minimax-cli", "minimax-mcp"], "commands": ["minimax"]},
        "config": {"handles": ["minimax-user-config"], "paths": ["~/.minimax-code/config.json"]},
        "auth": {"handles": ["MiniMax account session", "API credential store"]},
        "capability_evidence": [],
        "metadata_only": True,
    },
    "z-code": {
        "protocol": "MCP/ACP/App Server",
        "direction": "both",
        "launch": {"handles": ["zcode-app-server", "zcode-mcp"], "commands": ["zcode"]},
        "config": {"handles": ["zcode-user-config"], "paths": ["~/.zcode/config.json"]},
        "auth": {"handles": ["Z-Code account session", "MCP registration"]},
        "capability_evidence": [],
        "metadata_only": True,
    },
    "cursor": {
        "protocol": "MCP/ACP",
        "direction": "both",
        "launch": {"handles": ["cursor-agent-cli"], "commands": ["cursor-agent", "cursor"]},
        "config": {"handles": ["cursor-mcp-config"], "paths": ["~/.cursor/mcp.json"]},
        "auth": {"handles": ["Cursor account session", "ACP identity"]},
        "capability_evidence": [],
        "metadata_only": True,
    },
    "grok-build": {
        "protocol": "MCP/ACP",
        "direction": "both",
        "launch": {"handles": ["grok-build-cli"], "commands": ["grok"]},
        "config": {"handles": ["grok-build-user-config"], "paths": ["~/.grok-build/mcp.json"]},
        "auth": {"handles": ["Grok Build account session", "ACP identity"]},
        "capability_evidence": [],
        "metadata_only": True,
    },
    "claude-code": {
        "protocol": "protocol probe pending",
        "direction": "unknown",
        "launch": {"handles": ["claude-code-cli"], "commands": ["claude"]},
        "config": {"handles": ["claude-user-config"], "paths": ["~/.claude/settings.json"]},
        "auth": {"handles": ["Claude account session"]},
        "capability_evidence": [],
        "metadata_only": True,
    },
    "opencode": {
        "protocol": "protocol probe pending",
        "direction": "unknown",
        "launch": {"handles": ["opencode-cli"], "commands": ["opencode"]},
        "config": {"handles": ["opencode-user-config"], "paths": ["~/.config/opencode/opencode.json"]},
        "auth": {"handles": ["OpenCode account session"]},
        "capability_evidence": [],
        "metadata_only": True,
    },
    "deepseek-harness": {
        "protocol": "protocol probe pending",
        "direction": "unknown",
        "launch": {"handles": ["deepseek-harness-cli"], "commands": ["deepseek"]},
        "config": {"handles": ["deepseek-user-config"], "paths": ["~/.deepseek/config.json"]},
        "auth": {"handles": ["DeepSeek account session"]},
        "capability_evidence": [],
        "metadata_only": True,
    },
    "orca": {
        "protocol": "protocol probe pending",
        "direction": "unknown",
        "launch": {"handles": ["orca-cli"], "commands": ["orca"]},
        "config": {"handles": ["orca-user-config"], "paths": ["~/.orca/config.json"]},
        "auth": {"handles": ["Orca account session"]},
        "capability_evidence": [],
        "metadata_only": True,
    },
    "t3-code": {
        "protocol": "protocol probe pending",
        "direction": "unknown",
        "launch": {"handles": ["t3-code-cli"], "commands": ["t3-code"]},
        "config": {"handles": ["t3-code-user-config"], "paths": ["~/.t3-code/config.json"]},
        "auth": {"handles": ["T3 Code account session"]},
        "capability_evidence": [],
        "metadata_only": True,
    },
}

# Public aliases make the registry easy to inspect without exposing mutable
# internal objects through ``list_profiles``.
PROFILE_REGISTRY: Mapping[str, Mapping[str, Any]] = _REGISTRY
REGISTRY = PROFILE_REGISTRY
PROFILES = PROFILE_REGISTRY


def _profile(name: str) -> Mapping[str, Any]:
    try:
        return PROFILE_REGISTRY[name]
    except KeyError as error:
        raise UnknownHarnessProfile(f"Unknown harness profile: {name}") from error


def _resolve_path(template: str, root: Path) -> Path:
    """Resolve a metadata path below ``root`` without reading its contents."""
    if template.startswith("~/"):
        return root / template[2:]
    return root / template


def _config_paths(profile: Mapping[str, Any], root: Path) -> list[Path]:
    return [_resolve_path(path, root) for path in profile["config"].get("paths", ())]


def _directory(state_root, profile_id):
    directory = Path(state_root).resolve()
    for part in ('harness', profile_id):
        directory = directory / part
        try:
            info = directory.lstat()
        except FileNotFoundError:
            continue
        if not stat.S_ISDIR(info.st_mode) or getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError('Expected a local harness directory')
    return directory


def _write(path, data):
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        tmp = Path(stream.name)
        try:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        except BaseException:
            stream.close()
            tmp.unlink(missing_ok=True)
            raise
    try:
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def _read(path):
    try:
        if not stat.S_ISREG(path.lstat().st_mode) or path.stat().st_size > 65536:
            return None
        value = json.loads(path.read_bytes())
        return value if isinstance(value, dict) else None
    except (OSError, ValueError, RecursionError):
        return None


def _digest(data):
    return hashlib.sha256(dumps(data).encode()).hexdigest()


def _descriptor(profile_id):
    profile = _profile(profile_id)
    return dict(schema="mycelium.harness.descriptor.v1", profile_id=profile_id,
                protocol=profile["protocol"], commands=profile["launch"]["commands"])


def probe_profile(profile_id, *, root=None, state_root=None, ttl=3600, synthetic=False):
    """Check core receipt correlation in a temporary journal, without dispatching to a vendor."""
    if not synthetic or type(ttl) is not int or not 1 <= ttl <= 86400:
        raise ValueError("Use --synthetic and TTL in seconds (1..86400)")
    from mycelium_node import MyceliumNode, EchoAdapter
    from mycelium_store import Journal
    from uuid import uuid4
    descriptor = _descriptor(profile_id)
    home = Path(root) if root else Path.home()
    directory = _directory(state_root or home / ".mycelium", profile_id)
    now = int(time.time())
    operation = 'probe:' + str(uuid4())
    destination = 'reference/echo'
    with tempfile.TemporaryDirectory() as scratch:
        journal = Journal.initialize(Path(scratch) / 'probe.sqlite', 'probe', destination)
        for capability in ('consult', 'status.read'):
            journal.set_grant('probe', destination, capability, True)
        node = MyceliumNode(journal, {'probe': 'synthetic'}, EchoAdapter(), profile=destination)
        request = dict(message=dict(messageId=operation, role='ROLE_USER', parts=[dict(text=operation)],
                       metadata=dict(mycelium=dict(destination=destination, operation='consult',
                                                 receiver_epoch='probe', expires_at=now+60))),
                       configuration=dict(returnImmediately=True))
        first = node.rpc('probe', 'SendMessage', request)['task']
        node.dispatch_once()
        found = node.rpc('probe', 'FindReceipt', dict(operation_id=operation, receiver_epoch='probe'))
        if (found['id'] != first['id'] or found['contextId'] != operation
                or found['artifacts'][0]['parts'][0]['text'] != operation):
            raise ValueError('Synthetic receipt mismatch')
    evidence = dict(schema='mycelium.synthetic.v1', profile_id=profile_id, operation_id=operation,
                    descriptor_digest=_digest(descriptor), issued_at=now, expires_at=now+ttl,
                    evidence_kind='synthetic', native_identity=destination, product_verified=False)
    _write(directory / 'evidence.json', dumps(evidence).encode())
    return HarnessResult(evidence, state='probed')


def inventory_profiles(*, root: str | Path | None = None,
                       state_root: str | Path | None = None) -> HarnessResult:
    """Stat-only matrix for every known profile; never launches a product."""
    home = Path(root) if root is not None else Path.home()
    evidence_root = Path(state_root) if state_root is not None else home / ".mycelium"
    profiles = []
    for profile_id in sorted(PROFILE_REGISTRY):
        result = doctor_profile(profile_id, root=home, state_root=evidence_root)
        profiles.append({
            "profile_id": profile_id,
            "state": result["state"],
            "synthetic_probe": result["synthetic_probe"],
            "commands": result["commands_present"],
            "config_present": result["config_present"],
            "product_verified": False,
        })
    return HarnessResult(schema="mycelium.harness.inventory.v1", mode="stat-only",
                         profiles=profiles)


def install_descriptor(profile_id: str, home: str | Path) -> HarnessResult:
    """Install only MYCELIUM's descriptor under --home, preserving a backup."""
    descriptor = _descriptor(profile_id)
    directory = _directory(home, profile_id)
    target = directory / 'descriptor.json'
    backup = directory / 'descriptor.json.bak'
    if target.exists():
        if _read(target) is None:
            raise ValueError("Invalid descriptor; original left intact")
        _write(backup, target.read_bytes())
    _write(target, dumps(descriptor).encode())
    return HarnessResult(schema="mycelium.harness.install.v1", profile_id=profile_id,
                         descriptor=str(target), backup=str(backup) if backup.is_file() else None)


def list_profiles() -> HarnessResult:
    """Return all registry profiles in stable lexical order."""
    profiles = []
    for profile_id in sorted(PROFILE_REGISTRY):
        profile = copy.deepcopy(dict(PROFILE_REGISTRY[profile_id]))
        profile["profile_id"] = profile_id
        profiles.append(profile)
    return HarnessResult(schema="mycelium.harness.registry.v1", profiles=profiles)


def doctor_profile(
    profile_id: str,
    *,
    root: str | Path | None = None,
    state_root: str | Path | None = None,
) -> HarnessResult:
    """Inspect one profile using metadata and filesystem existence checks.

    ``root`` is the synthetic HOME used to resolve declared config paths.
    ``state_root`` contains MYCELIUM's local evidence markers.  Marker and
    config contents are never opened, so an auth-bearing file is safe to stat.
    """
    profile = _profile(profile_id)
    home = Path(root) if root is not None else Path.home()
    evidence_root = Path(state_root) if state_root is not None else home / ".mycelium"
    config_paths = _config_paths(profile, home)
    directory = _directory(evidence_root, profile_id)
    descriptor = _descriptor(profile_id)
    installed = _read(directory / 'descriptor.json') == descriptor
    evidence = _read(directory / 'evidence.json') or {}
    issued, expires = evidence.get('issued_at'), evidence.get('expires_at')
    probed = (evidence.get('schema') == 'mycelium.synthetic.v1'
              and evidence.get('profile_id') == profile_id
              and evidence.get('descriptor_digest') == _digest(descriptor)
              and evidence.get('evidence_kind') == 'synthetic'
              and evidence.get('native_identity') == 'reference/echo'
              and type(issued) is int and type(expires) is int
              and issued <= time.time() < expires <= issued + 86400)
    configs = sorted(str(path) for path in config_paths if path.is_file())
    configured = installed or bool(configs)
    result = copy.deepcopy(dict(profile))
    result.update(profile_id=profile_id, schema='mycelium.harness.doctor.v1',
                  state='configured' if configured else 'discovered',
                  checks=dict(discovered=True, configured=configured, paired=False,
                              probed=False, verified=False),
                  synthetic_probe='probed' if probed else 'unverified',
                  config_present=configs, descriptor_installed=installed,
                  commands_present=[dict(command=cmd, path=resolved)
                                    for cmd in profile['launch']['commands']
                                    if (resolved := shutil.which(cmd))],
                  product_verified=False)
    try:
        from mycelium_setup import metadata
        result.update(metadata(evidence_root, profile_id))
    except (ImportError, OSError, ValueError):
        # A malformed or unavailable agent report never changes stat-only doctor.
        result.update(agent_handoffs=[], agent_reports=[], agent_report_status=None)
    return HarnessResult(result)


def doctor(profile_id: str, **kwargs: Any) -> HarnessResult:
    """Compatibility alias for callers that prefer the short verb."""
    return doctor_profile(profile_id, **kwargs)


def dumps(value: Any) -> str:
    """Serialize harness output deterministically for the command line."""
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
