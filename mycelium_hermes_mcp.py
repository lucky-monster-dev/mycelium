"""Install and diagnose the MYCELIUM stdio bridge in a Hermes profile."""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path


EXPECTED_TOOLS = ("ask_agent", "read_receipt")
ALIAS = re.compile(r"[a-z0-9][a-z0-9_-]{0,47}")
HERMES_PLATFORMS = frozenset({
    "api_server", "a2a", "bluebubbles", "cli", "cron", "discord", "email",
    "google_chat", "homeassistant", "mattermost", "matrix", "qqbot", "signal",
    "slack", "teams", "telegram", "webhook", "whatsapp", "whatsapp_cloud", "yuanbao",
})
class HermesMcpError(ValueError):
    """A safe, operator-facing installation or diagnostic error."""


def register(sub):
    install = sub.add_parser(
        "install-hermes-mcp",
        help="Register the MYCELIUM stdio bridge in one Hermes profile",
    )
    _register_options(install)
    install.add_argument("--dry-run", action="store_true", help="Show the registration without changing Hermes")

    doctor = sub.add_parser(
        "doctor-hermes-mcp",
        help="Check MYCELIUM registration, bridge tools, and pairing state",
    )
    _register_options(doctor)


def _register_options(parser):
    parser.add_argument("--profile", default="default", help="Hermes profile (default: default)")
    parser.add_argument("--name", default="mycelium", help="Hermes MCP server name")
    parser.add_argument("--platform", choices=sorted(HERMES_PLATFORMS), default="cli",
                        help="Hermes active catalog to enable (default: cli)")
    parser.add_argument("--python", type=Path, help="Python executable that imports the MCP SDK")
    parser.add_argument("--hermes", type=Path, help="Hermes CLI executable")
    parser.add_argument("--package", type=Path, help="MYCELIUM .pyz or source entrypoint")
    parser.add_argument("--ca", type=Path, help="CA file passed to the MYCELIUM bridge")
    parser.add_argument("--label", help="Bridge label (defaults to the MCP server name)")


def _absolute(path: Path) -> str:
    return str(path.expanduser().resolve(strict=False))


def _find_hermes(explicit: Path | None) -> Path:
    candidates = []
    if explicit:
        candidates.append(explicit)
    env = os.environ.get("MYCELIUM_HERMES")
    if env:
        candidates.append(Path(env))
    local = os.environ.get("LOCALAPPDATA")
    if local:
        candidates.append(Path(local) / "hermes" / "bin" / "hermes.exe")
    found = shutil.which("hermes")
    if found:
        candidates.append(Path(found))
    if explicit and not explicit.is_file():
        raise HermesMcpError("Указанный --hermes не найден")
    for candidate in candidates:
        if candidate.is_file():
            return candidate.resolve()
    raise HermesMcpError("Hermes CLI не найден; укажи --hermes <path>")


def _can_import_mcp(candidate: Path) -> bool:
    try:
        result = subprocess.run(
            [str(candidate), "-c", "import mcp"],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


def _find_python(explicit: Path | None) -> Path:
    candidates = []
    if explicit:
        candidates.append(explicit)
    env = os.environ.get("MYCELIUM_HERMES_PYTHON")
    if env:
        candidates.append(Path(env))
    local = os.environ.get("LOCALAPPDATA")
    if local:
        candidates.append(Path(local) / "hermes" / "hermes-agent" / "venv" / "Scripts" / "python.exe")
    candidates.extend([Path(sys.executable), Path(shutil.which("python") or "python")])
    seen = set()
    if explicit and not explicit.is_file():
        raise HermesMcpError("Указанный --python не найден")
    for candidate in candidates:
        try:
            resolved = candidate.absolute()
        except OSError:
            continue
        if resolved in seen or not resolved.is_file():
            continue
        seen.add(resolved)
        if _can_import_mcp(resolved):
            return resolved
        if explicit:
            raise HermesMcpError("Указанный --python не импортирует MCP SDK")
    raise HermesMcpError("Python с установленным MCP SDK не найден; укажи --python <path>")


def _hermes_install_root(path: Path) -> Path:
    resolved = path.resolve(strict=False)
    for parent in (resolved.parent, *resolved.parents):
        if (parent / "hermes-agent").is_dir() or (parent / "bin" / "hermes.exe").is_file():
            return parent
    return resolved.parent


def _package(explicit: Path | None) -> Path:
    candidate = explicit or Path(sys.argv[0])
    if explicit and not explicit.is_file():
        raise HermesMcpError("Указанный --package не найден")
    if not candidate.is_file():
        candidate = Path(__file__).resolve().with_name("mycelium.py")
    if not candidate.is_file():
        raise HermesMcpError("Не найден MYCELIUM.pyz; укажи --package <path>")
    return candidate.resolve()


def _validate_agent(home: Path, agent: str) -> None:
    if agent == "default":
        return
    if not ALIAS.fullmatch(agent):
        raise HermesMcpError("Имя MYCELIUM agent должно содержать lowercase letters, digits, _ или -")
    path = home / ("agent-" + agent)
    if path.is_symlink() or (path.exists() and
            getattr(path.lstat(), "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise HermesMcpError("Каталог MYCELIUM agent не должен быть ссылкой")


def _validate_platform(platform: str) -> str:
    if not isinstance(platform, str) or platform not in HERMES_PLATFORMS:
        raise HermesMcpError(
            "Неизвестная Hermes platform; выбери одну из: " + ", ".join(sorted(HERMES_PLATFORMS))
        )
    return platform


def expected_server(args) -> dict:
    if getattr(args, "hermes", None) and not args.python:
        raise HermesMcpError(
            "При явном --hermes укажи и --python из той же Hermes installation"
        )
    if getattr(args, "hermes", None):
        hermes = _find_hermes(args.hermes)
        python = _find_python(args.python)
        if _hermes_install_root(hermes) != _hermes_install_root(python):
            raise HermesMcpError("--hermes и --python должны быть из одной Hermes installation")
    else:
        python = _find_python(args.python)
    package = _package(args.package)
    bridge_args = [
        "-B", str(package), "--home", _absolute(args.home), "--agent", args.agent,
        "chat", "--label", args.label or args.name,
    ]
    if args.ca:
        bridge_args.extend(["--ca", _absolute(args.ca)])
    return {
        "command": str(python),
        "args": bridge_args,
        "enabled": True,
    }


def _normal(value: object) -> str:
    text = str(value)
    if os.name == "nt" or "/" in text or "\\" in text:
        return os.path.normcase(os.path.normpath(text))
    return text


def same_server(actual: object, expected: object) -> bool:
    if not isinstance(actual, dict) or not isinstance(expected, dict):
        return False
    if "url" in actual or "url" in expected:
        return False
    if _normal(actual.get("command")) != _normal(expected.get("command")):
        return False
    actual_args = actual.get("args")
    expected_args = expected.get("args")
    if not isinstance(actual_args, list) or not isinstance(expected_args, list) or len(actual_args) != len(expected_args):
        return False
    path_indexes = {1}
    for index, value in enumerate(expected_args[:-1]):
        if value in {"--home", "--ca"}:
            path_indexes.add(index + 1)
    return all(
        (_normal(left) == _normal(right) if index in path_indexes else left == right)
        for index, (left, right) in enumerate(zip(actual_args, expected_args))
    )


_READ_ENTRY = r'''
import json, sys
sys.path.insert(0, sys.argv[2])
from hermes_cli.config import read_user_config_raw, get_config_path
from hermes_cli.mcp_config import _get_mcp_servers, server_configs_with_sources
name = sys.argv[1]
raw = read_user_config_raw(get_config_path())
servers = raw.get("mcp_servers") if isinstance(raw, dict) else None
actual = servers.get(name) if isinstance(servers, dict) else None
if actual is None:
    effective, _sources = server_configs_with_sources(_get_mcp_servers())
    print(json.dumps({"state": "occupied" if name in effective else "missing"}))
else:
    print(json.dumps({"state": "found", "entry": actual}, ensure_ascii=True))
'''


_READ_EFFECTIVE_ENTRY = r'''
import json, os, sys
from pathlib import Path
sys.path.insert(0, sys.argv[3])
from hermes_cli.config import get_config_path, load_config, read_user_config_raw
from tools.mcp.transport import _load_mcp_config
name = sys.argv[1]
platform = sys.argv[2]
source_root = Path(sys.argv[3])
raw = read_user_config_raw(get_config_path())
servers = raw.get("mcp_servers") if isinstance(raw, dict) else None
def enabled(value):
    return isinstance(value, str) and value.strip().lower() in {"1", "true", "yes", "on"}
from hermes_cli import env_loader
lookup = env_loader._bootstrap_env(Path(get_config_path()).parent, source_root / ".env")
safe = lookup.get("HERMES_SAFE_MODE")
if enabled(safe):
    print(json.dumps({"raw": isinstance(servers, dict) and name in servers,
                      "entry": None, "inactive": "safe_mode"}, ensure_ascii=True))
    raise SystemExit(0)
config = load_config()
from tools.toolsets import _get_platform_tools
explicit = [item.strip() for item in str(lookup.get("HERMES_TUI_TOOLSETS") or "").split(",") if item.strip()]
session_selected = any(item in {"all", "*"} for item in explicit)
if explicit and not session_selected:
    from tui_gateway.agent_factory import _resolve_explicit_toolsets
    from tools.toolsets import validate_toolset
    resolved = _resolve_explicit_toolsets(explicit, validate_toolset)
    if isinstance(resolved, list):
        session_selected = True
        if name not in resolved and ("mcp-" + name) not in resolved:
            print(json.dumps({"raw": isinstance(servers, dict) and name in servers,
                              "entry": None, "inactive": "session_toolsets"}, ensure_ascii=True))
            raise SystemExit(0)
selected = _get_platform_tools(config, platform, include_default_mcp_servers=True)
if not session_selected and name not in selected:
    print(json.dumps({"raw": isinstance(servers, dict) and name in servers,
                      "entry": None, "inactive": "platform_toolsets"}, ensure_ascii=True))
    raise SystemExit(0)
import hermes_cli.env_loader as env_loader
original_loader = env_loader.load_hermes_dotenv
env_loader.load_hermes_dotenv = lambda **kwargs: []
try:
    effective = _load_mcp_config()
finally:
    env_loader.load_hermes_dotenv = original_loader
entry = effective.get(name) if isinstance(effective, dict) else None
print(json.dumps({"raw": isinstance(servers, dict) and name in servers,
                  "entry": entry if isinstance(entry, dict) else None}, ensure_ascii=True))
'''


_PROBE_ENTRY = r'''
import json, sys
sys.path.insert(0, sys.argv[2])
name = sys.argv[1]
entry = json.loads(sys.stdin.read())
import hermes_cli.env_loader as env_loader
original_loader = env_loader.load_hermes_dotenv
env_loader.load_hermes_dotenv = lambda **kwargs: []
try:
    from hermes_cli.mcp_config import _probe_single_server
    tools = _probe_single_server(name, entry)
finally:
    env_loader.load_hermes_dotenv = original_loader
print(json.dumps({"tools": [name for name, _description in tools]}, ensure_ascii=True))
'''


def _hermes_source_root(hermes_python: Path) -> Path:
    source_root = next(
        (parent for parent in hermes_python.parents if (parent / "hermes_cli").is_dir()),
        None,
    )
    if source_root is None:
        raise HermesMcpError("Не найден исходный runtime Hermes")
    return source_root


def _profile_python_call(hermes_python: Path, hermes_home: Path, script: str,
                         args: list[str], payload: dict | None = None) -> object:
    env = os.environ.copy()
    env["HERMES_HOME"] = str(hermes_home)
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUTF8"] = "1"
    try:
        result = subprocess.run(
            [str(hermes_python), "-B", "-c", script, *args, str(_hermes_source_root(hermes_python))],
            input=None if payload is None else json.dumps(payload),
            capture_output=True, text=True, encoding="utf-8", errors="strict", env=env, timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise HermesMcpError(f"Операция Hermes profile не завершилась: {type(error).__name__}") from error
    if result.returncode != 0:
        raise HermesMcpError("Hermes profile не выполнил внутреннюю операцию")
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise HermesMcpError("Hermes profile вернул некорректный UTF-8 JSON") from error


def _read_entry(hermes_python: Path, hermes_home: Path, name: str) -> dict | None:
    result = _profile_python_call(hermes_python, hermes_home, _READ_ENTRY, [name])
    if isinstance(result, dict) and result.get("state") == "occupied":
        raise HermesMcpError(f"MCP имя '{name}' уже занято Hermes plugin-ом; выбери --name")
    if not isinstance(result, dict) or result.get("state") == "missing":
        return None
    entry = result.get("entry")
    return entry if isinstance(entry, dict) else None


def _read_effective_entry(hermes_python: Path, hermes_home: Path, name: str,
                          platform: str = "cli") -> dict | None:
    result = _read_effective_result(hermes_python, hermes_home, name, platform)
    entry = result.get("entry") if isinstance(result, dict) else None
    return entry if isinstance(entry, dict) else None


def _read_effective_result(hermes_python: Path, hermes_home: Path, name: str,
                           platform: str = "cli") -> dict:
    result = _profile_python_call(hermes_python, hermes_home, _READ_EFFECTIVE_ENTRY, [name, platform])
    return result if isinstance(result, dict) else {}


def _probe_entry(hermes_python: Path, hermes_home: Path, name: str, entry: dict) -> list[str]:
    result = _profile_python_call(hermes_python, hermes_home, _PROBE_ENTRY, [name], entry)
    if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
        raise HermesMcpError("Hermes MCP probe вернул некорректный результат")
    return [value for value in result["tools"] if isinstance(value, str)]


def _json_output(result: subprocess.CompletedProcess[str]) -> object:
    try:
        return json.loads(result.stdout)
    except (TypeError, json.JSONDecodeError) as error:
        raise HermesMcpError("Hermes вернул некорректный MCP JSON") from error


def _get_server(hermes: Path, profile: str, name: str) -> dict | None:
    listing = _run(hermes, profile, ["list", "--json"])
    if listing.returncode != 0:
        raise HermesMcpError("Hermes не смог прочитать выбранный профиль")
    rows = _json_output(listing)
    if not isinstance(rows, list) or not any(isinstance(row, dict) and row.get("name") == name for row in rows):
        return None
    result = _run(hermes, profile, ["get", name, "--json"])
    if result.returncode != 0:
        raise HermesMcpError("Hermes не смог прочитать регистрацию MYCELIUM")
    value = _json_output(result)
    return value if isinstance(value, dict) else None


def _test(hermes_python: Path, hermes_home: Path, name: str,
          entry: dict) -> tuple[bool, list[str]]:
    if not _enabled(entry) or not _filters_ok(entry):
        return False, []
    names = _probe_entry(hermes_python, hermes_home, name, entry)
    return set(names) == set(EXPECTED_TOOLS), names


def _filters_ok(payload: dict) -> bool:
    filters = payload.get("tools")
    if not isinstance(filters, dict):
        return filters is None
    include = filters.get("include")
    exclude = filters.get("exclude")
    if include is not None and not isinstance(include, (list, tuple)):
        return False
    if exclude is not None and not isinstance(exclude, (list, tuple)):
        return False
    if isinstance(exclude, (list, tuple)) and exclude:
        return False
    if isinstance(include, (list, tuple)) and (not all(isinstance(item, str) for item in include)
                                               or set(include) != set(EXPECTED_TOOLS)):
        return False
    return True


def _enabled(entry: dict) -> bool:
    def boolean(value: object, default: bool) -> bool:
        if isinstance(value, (bool, int, float)):
            return bool(value)
        if isinstance(value, str):
            token = value.strip().lower()
            if token in {"1", "true", "yes", "on"}:
                return True
            if token in {"0", "false", "no", "off"}:
                return False
        return default
    return boolean(entry.get("enabled", True), True) and not boolean(entry.get("disabled", False), False)


def _effective_ok(entry: object, expected: dict) -> bool:
    return (isinstance(entry, dict) and not any(key in entry for key in ("url", "cwd", "env", "transport")) and
            isinstance(entry.get("command"), str) and bool(entry.get("command")) and
            isinstance(entry.get("args"), list) and same_server(entry, expected)
            and _enabled(entry) and _filters_ok(entry))


def _pairing_state(home: Path, agent: str) -> str:
    path = home if agent == "default" else home / ("agent-" + agent)
    return "paired" if (path / "peer").is_file() else "missing"


_ATOMIC_CREATE = r'''
import json, sys
sys.path.insert(0, sys.argv[2])
from hermes_cli.config import get_config_path, is_managed, user_config_edit, _write_user_config
name = sys.argv[1]
entry = json.loads(sys.stdin.read())
if is_managed():
    raise SystemExit(5)
path = get_config_path()
with user_config_edit(path) as config:
    from hermes_cli.profiles_run_elsewhere import run_elsewhere_for_home
    if run_elsewhere_for_home(path.parent) is not None:
        raise SystemExit(3)
    if "mcp_servers" not in config:
        servers = {}
        config["mcp_servers"] = servers
    else:
        servers = config["mcp_servers"]
        if not isinstance(servers, dict):
            raise SystemExit(6)
    if name in servers:
        raise SystemExit(2)
    from hermes_cli.mcp_config import _get_mcp_servers, server_configs_with_sources
    effective, _sources = server_configs_with_sources(_get_mcp_servers())
    if name in effective:
        raise SystemExit(4)
    servers[name] = entry
    _write_user_config(path, config)
'''


_ATOMIC_ENABLE = r'''
import json, sys
sys.path.insert(0, sys.argv[2])
from hermes_cli.config import get_config_path, is_managed, user_config_edit, _write_user_config
from hermes_cli.toolset_validation import parse_platform_toolsets_value
from tools.toolsets import _platform_default_toolset
payload = json.loads(sys.stdin.read())
name = sys.argv[1]
platform = sys.argv[3]
expected = payload.get("entry")
if is_managed():
    raise SystemExit(5)
path = get_config_path()
with user_config_edit(path) as config:
    from hermes_cli.profiles_run_elsewhere import run_elsewhere_for_home
    if run_elsewhere_for_home(path.parent) is not None:
        raise SystemExit(3)
    servers = config.get("mcp_servers")
    if not isinstance(servers, dict) or servers.get(name) != expected:
        raise SystemExit(7)
    platform_toolsets = config.get("platform_toolsets")
    if not isinstance(platform_toolsets, dict):
        raise SystemExit(8)
    selected = parse_platform_toolsets_value(platform_toolsets.get(platform))
    if platform in platform_toolsets and selected is None:
        raise SystemExit(8)
    if selected is None:
        selected = [_platform_default_toolset(platform)]
    selected = [str(value) for value in selected]
    if name not in selected:
        selected.append(name)
        platform_toolsets[platform] = selected
        _write_user_config(path, config)
'''


def _atomic_create(hermes_python: Path, hermes_home: Path, name: str, entry: dict) -> int:
    env = os.environ.copy()
    env["HERMES_HOME"] = str(hermes_home)
    source_root = next(
        (parent for parent in hermes_python.parents if (parent / "hermes_cli").is_dir()),
        None,
    )
    if source_root is None:
        raise HermesMcpError("Не найден исходный runtime Hermes для атомарной записи")
    try:
        result = subprocess.run(
            [str(hermes_python), "-B", "-c", _ATOMIC_CREATE, name, str(source_root)],
            input=json.dumps(entry),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise HermesMcpError(f"Атомарная регистрация Hermes не завершилась: {type(error).__name__}") from error
    return result.returncode


def _atomic_enable(hermes_python: Path, hermes_home: Path, name: str,
                   platform: str, entry: dict) -> int:
    env = os.environ.copy()
    env["HERMES_HOME"] = str(hermes_home)
    source_root = next(
        (parent for parent in hermes_python.parents if (parent / "hermes_cli").is_dir()),
        None,
    )
    if source_root is None:
        raise HermesMcpError("Не найден исходный runtime Hermes для активации MCP")
    try:
        result = subprocess.run(
            [str(hermes_python), "-B", "-c", _ATOMIC_ENABLE, name, str(source_root), platform],
            input=json.dumps({"entry": entry}),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise HermesMcpError(f"Активация Hermes MCP не завершилась: {type(error).__name__}") from error
    return result.returncode


_RESOLVE_HOME = r'''
import json, sys
sys.path.insert(0, sys.argv[2])
from hermes_cli.profiles import resolve_profile_env
from hermes_cli.profiles_run_elsewhere import run_elsewhere_for_home
home = resolve_profile_env(sys.argv[1])
if run_elsewhere_for_home(home) is not None:
    raise SystemExit(2)
print(json.dumps({"home": str(home)}, ensure_ascii=True))
'''


def _resolve_hermes_home(hermes_python: Path, profile: str) -> Path:
    source_root = next(
        (parent for parent in hermes_python.parents if (parent / "hermes_cli").is_dir()),
        None,
    )
    if source_root is None:
        raise HermesMcpError("Не найден исходный runtime Hermes для разрешения профиля")
    try:
        result = subprocess.run(
            [str(hermes_python), "-B", "-c", _RESOLVE_HOME, profile, str(source_root)],
            capture_output=True, text=True, encoding="utf-8", errors="strict", timeout=30,
            env=os.environ.copy(),
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise HermesMcpError(f"Разрешение Hermes profile не завершилось: {type(error).__name__}") from error
    if result.returncode == 2:
        raise HermesMcpError("Выбранный Hermes profile сейчас обслуживается другим процессом")
    if result.returncode != 0:
        raise HermesMcpError("Hermes не смог разрешить выбранный profile")
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise HermesMcpError("Hermes вернул некорректный UTF-8 путь profile") from error
    value = payload.get("home") if isinstance(payload, dict) else None
    if not isinstance(value, str) or not value:
        raise HermesMcpError("Hermes вернул пустой путь profile")
    return Path(value).resolve(strict=False)


def _report(args, expected: dict, actual: dict | None, *, tested: bool, tools: list[str],
            install_state: str, inactive_reason: str | None = None) -> dict:
    return {
        "state": install_state,
        "profile": args.profile,
        "name": args.name,
        "platform": getattr(args, "platform", "cli"),
        "registered": actual is not None,
        "exact": actual is not None and actual == expected,
        "enabled": bool(actual and _enabled(actual)),
        "bridge_tools": tools,
        "expected_tools": list(EXPECTED_TOOLS),
        "tested": tested,
        "inactive_reason": inactive_reason,
        "pairing": _pairing_state(args.home, args.agent),
    }


def install(args):
    _find_hermes(args.hermes)
    _validate_agent(args.home, args.agent)
    _validate_platform(args.platform)
    expected = expected_server(args)
    hermes_home = _resolve_hermes_home(Path(expected["command"]), args.profile)
    hermes_python = Path(expected["command"])
    actual = _read_entry(hermes_python, hermes_home, args.name)
    if actual is not None and actual != expected:
        raise HermesMcpError(
            f"MCP имя '{args.name}' уже занято другой конфигурацией; выбери --name или исправь её вручную"
        )
    if args.dry_run:
        return _report(args, expected, actual, tested=False, tools=[],
                       install_state="would_install" if actual is None else "unchanged")
    if actual is None:
        result = _atomic_create(
            hermes_python, hermes_home, args.name, expected
        )
        if result == 2:
            actual = _read_entry(hermes_python, hermes_home, args.name)
            if actual == expected:
                state = "unchanged"
            else:
                raise HermesMcpError("MCP имя занято другой конфигурацией; выбери --name")
        elif result == 4:
            raise HermesMcpError(f"MCP имя '{args.name}' уже занято Hermes plugin-ом; выбери --name")
        elif result == 5:
            raise HermesMcpError("Hermes managed installation отказал в изменении профиля; используй штатный package-manager override")
        elif result == 6:
            raise HermesMcpError("Hermes profile содержит mcp_servers не-словарь; запись не изменена")
        elif result != 0:
            raise HermesMcpError("Hermes не зарегистрировал MYCELIUM MCP атомарно")
        if result != 2:
            actual = _read_entry(hermes_python, hermes_home, args.name)
        if actual is None or actual != expected:
            raise HermesMcpError("MYCELIUM MCP не подтвердился после регистрации")
        if result != 2:
            state = "installed"
    else:
        state = "unchanged"
        if not _enabled(actual):
            raise HermesMcpError("MYCELIUM MCP зарегистрирован, но выключен в Hermes; включи его явно")
    effective_result = _read_effective_result(hermes_python, hermes_home, args.name, args.platform)
    effective = effective_result.get("entry") if isinstance(effective_result.get("entry"), dict) else None
    if effective is None and effective_result.get("inactive") == "platform_toolsets":
        enable_result = _atomic_enable(hermes_python, hermes_home, args.name, args.platform, expected)
        if enable_result not in (0,):
            if enable_result == 3:
                raise HermesMcpError("Выбранный Hermes profile сейчас обслуживается другим процессом")
            if enable_result == 5:
                raise HermesMcpError("Hermes managed installation отказал в изменении active catalog")
            if enable_result == 7:
                raise HermesMcpError("Регистрация MYCELIUM изменилась до активации; повтори doctor")
            if enable_result == 8:
                raise HermesMcpError("Hermes profile содержит malformed platform_toolsets; запись не изменена")
            raise HermesMcpError("Hermes не активировал MYCELIUM в platform_toolsets")
        effective_result = _read_effective_result(hermes_python, hermes_home, args.name, args.platform)
        effective = effective_result.get("entry") if isinstance(effective_result.get("entry"), dict) else None
    if not _effective_ok(effective, expected):
        return _report(args, expected, actual, tested=False, tools=[], install_state="inactive",
                       inactive_reason=effective_result.get("inactive") or "effective_catalog")
    try:
        passed, tools = _test(hermes_python, hermes_home, args.name, effective)
    except HermesMcpError as error:
        raise HermesMcpError(f"MYCELIUM MCP probe не прошёл: {error}") from error
    latest = _read_entry(hermes_python, hermes_home, args.name)
    if not passed or latest != expected:
        raise HermesMcpError("MYCELIUM MCP зарегистрирован, но его stdio-проверка не прошла")
    latest_effective = _read_effective_result(hermes_python, hermes_home, args.name, args.platform)
    latest_entry = latest_effective.get("entry") if isinstance(latest_effective.get("entry"), dict) else None
    if not _effective_ok(latest_entry, expected):
        return _report(args, expected, latest, tested=False, tools=tools, install_state="test_failed",
                       inactive_reason=latest_effective.get("inactive") or "effective_catalog")
    return _report(args, expected, latest, tested=True, tools=tools, install_state=state)


def doctor(args):
    _find_hermes(args.hermes)
    _validate_agent(args.home, args.agent)
    _validate_platform(args.platform)
    expected = expected_server(args)
    hermes_home = _resolve_hermes_home(Path(expected["command"]), args.profile)
    hermes_python = Path(expected["command"])
    actual = _read_entry(hermes_python, hermes_home, args.name)
    if actual is None:
        return _report(args, expected, None, tested=False, tools=[], install_state="missing")
    if actual != expected:
        return _report(args, expected, actual, tested=False, tools=[], install_state="conflict")
    if not _enabled(actual):
        return _report(args, expected, actual, tested=False, tools=[], install_state="disabled")
    if not _filters_ok(actual):
        return _report(args, expected, actual, tested=False, tools=[], install_state="filtered")
    effective_result = _read_effective_result(hermes_python, hermes_home, args.name, args.platform)
    effective = effective_result.get("entry") if isinstance(effective_result.get("entry"), dict) else None
    if not _effective_ok(effective, expected):
        return _report(args, expected, actual, tested=False, tools=[], install_state="inactive",
                       inactive_reason=effective_result.get("inactive") or "effective_catalog")
    try:
        passed, tools = _test(hermes_python, hermes_home, args.name, effective)
    except HermesMcpError as error:
        raise HermesMcpError(f"MYCELIUM MCP probe не прошёл: {error}") from error
    latest = _read_entry(hermes_python, hermes_home, args.name)
    exact = latest == expected
    latest_effective = _read_effective_result(hermes_python, hermes_home, args.name, args.platform)
    latest_entry = latest_effective.get("entry") if isinstance(latest_effective.get("entry"), dict) else None
    effective_ok = _effective_ok(latest_entry, expected)
    return _report(args, expected, latest, tested=passed and exact and effective_ok, tools=tools,
                   install_state="healthy" if passed and exact and effective_ok else "test_failed",
                   inactive_reason=None if effective_ok else latest_effective.get("inactive") or "effective_catalog")


def run(args):
    return install(args) if args.cmd == "install-hermes-mcp" else doctor(args)
