"""Agent-led harness setup handoffs and immutable outcome reports.

This module deliberately stops at planning and validation.  It never reads
vendor configuration contents, credentials or auth material, starts a vendor
process, performs network I/O, or mutates a vendor configuration.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
from pathlib import Path
import stat
import tempfile
from typing import Any, Mapping

import mycelium_harness


HANDOFF_SCHEMA = "mycelium.harness.handoff.v1"
REPORT_SCHEMA = "mycelium.harness.report.v1"
REPORT_STATUSES = ("verified", "partial", "blocked", "experimental")
EVIDENCE_KINDS = ("source", "package", "synthetic", "live")
CHECK_STATUSES = ("pass", "fail", "blocked", "skipped", "unknown")
HANDOFF_ID_RE = re.compile(r'[0-9a-f]{64}\Z')
SECRET_KEY_PARTS = ("token", "password", "secret", "private_key", "api_key", "credential")
SECRET_VALUE_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z ]+-----"),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{12,}"),
    re.compile(r"\b(?:sk|ghp|github_pat|xox[baprs])-[_A-Za-z0-9-]{12,}\b", re.I),
)

_REPORT_KEYS = {
    "schema", "handoff_id", "profile_id", "status", "checks", "planned_changes",
    "applied_changes", "approval", "remediations", "next_action",
}
_CHANGE_KEYS = {"id", "scope", "risk", "rollback", "verification", "status", "approved"}
_CHECK_KEYS = {"id", "status", "evidence_kind", "evidence_ref", "detail"}
_REMEDIATION_KEYS = {
    "id", "cause", "scope", "risk", "rollback", "verification", "status", "approval_required",
}


class SetupContractError(ValueError):
    """Raised when a handoff or report violates the public contract."""


def _dumps(value: Any, *, pretty: bool = False) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        indent=2 if pretty else None,
        separators=None if pretty else (",", ":"),
    )


def _digest(value: Mapping[str, Any]) -> str:
    return hashlib.sha256(_dumps(value).encode("utf-8")).hexdigest()


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise
    try:
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _create_immutable(path: Path, data: bytes) -> bool:
    """Create a file exactly once; return False when another writer won."""
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    try:
        descriptor = os.open(path, flags, 0o600)
    except FileExistsError:
        return False
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    return True


def _read_json(path: Path) -> dict[str, Any] | None:
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or path.stat().st_size > 256 * 1024:
            return None
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError, UnicodeError):
        return None
    return value if isinstance(value, dict) else None


def _state_root(home: str | Path | None) -> Path:
    return Path(home) if home is not None else Path.home() / ".mycelium"


def _profile_root(state_root: Path, profile_id: str) -> Path:
    if not profile_id or profile_id in (".", "..") or "/" in profile_id or "\\" in profile_id:
        raise SetupContractError("Invalid harness profile id")
    return state_root / "harness" / profile_id


def _selected_profiles(profile_id: str | None) -> list[str]:
    if profile_id is None:
        return sorted(mycelium_harness.PROFILE_REGISTRY)
    if profile_id not in mycelium_harness.PROFILE_REGISTRY:
        raise mycelium_harness.UnknownHarnessProfile(f"Unknown harness profile: {profile_id}")
    return [profile_id]


def _adapter_candidate(profile_id: str, profile: Mapping[str, Any]) -> dict[str, Any]:
    protocol = str(profile.get("protocol", ""))
    pending = "pending" in protocol.lower() or str(profile.get("direction", "unknown")) == "unknown"
    if pending:
        return {
            "profile_id": profile_id,
            "selection_blocked": True,
            "reason": "Registry protocol is pending; runtime discovery must identify a supported route.",
            "evidence_required": ["version", "capabilities", "config_scope"],
        }
    return {
        "profile_id": profile_id,
        "candidate_id": f"registry:{profile_id}",
        "protocol": protocol,
        "selection_blocked": False,
        "evidence_required": ["version", "capabilities", "config_scope", "doctor"],
    }


def _handoff_payload(profile_id: str | None, observations: list[dict[str, Any]]) -> dict[str, Any]:
    selected = profile_id if profile_id is not None else "*"
    candidates = [
        _adapter_candidate(item["profile_id"], mycelium_harness.PROFILE_REGISTRY[item["profile_id"]])
        for item in observations
    ]
    descriptor_digests = {
        item["profile_id"]: mycelium_harness._digest(mycelium_harness._descriptor(item["profile_id"]))
        for item in observations
    }
    payload: dict[str, Any] = {
        "schema": HANDOFF_SCHEMA,
        "profile_id": selected,
        "descriptor_digests": descriptor_digests,
        "observations": observations,
        "adapter_candidates": candidates,
        "workflow": [
            {"id": "discover", "required": True},
            {"id": "version_config", "required": True},
            {"id": "choose_adapter", "required": True},
            {"id": "draft_plan", "required": True},
            {"id": "request_approval", "required": True},
            {"id": "apply", "required": True},
            {"id": "doctor", "required": True},
            {"id": "report", "required": True},
        ],
        "change_policy": {
            "approval_required": True,
            "minimal_scoped_changes": True,
            "no_secret_values": True,
            "rollback_required": True,
            "post_apply_verification_required": True,
            "vendor_mutation_by_core": False,
        },
        "repair_policy": {
            "no_blind_retry": True,
            "one_bounded_remediation_per_cause": True,
            "new_approval_required": True,
            "unknown_external_result_requires_status_read": True,
            "partial_or_blocked_must_propose_remediation": True,
        },
        "expected_report_schema": REPORT_SCHEMA,
    }
    payload["handoff_id"] = _digest(payload)
    return payload


def create_handoff(
    profile_id: str | None = None,
    *,
    root: str | Path | None = None,
    state_root: str | Path | None = None,
) -> tuple[dict[str, Any], Path]:
    state = _state_root(state_root)
    observations = []
    for profile in _selected_profiles(profile_id):
        observation = dict(mycelium_harness.doctor_profile(profile, root=root, state_root=state))
        for key in ("agent_handoffs", "agent_reports", "agent_report_status"):
            observation.pop(key, None)
        observations.append(observation)
    payload = _handoff_payload(profile_id, observations)
    storage_profile = profile_id or "_all"
    target = _profile_root(state, storage_profile) / "handoffs" / f"{payload['handoff_id']}.json"
    encoded = (_dumps(payload) + "\n").encode("utf-8")
    existing = _read_json(target)
    if existing is not None and _dumps(existing) != _dumps(payload):
        raise SetupContractError("Handoff ID conflict")
    if existing is None and not _create_immutable(target, encoded):
        existing = _read_json(target)
        if existing is None or _dumps(existing) != _dumps(payload):
            raise SetupContractError("Handoff ID conflict")
    return payload, target


def render_markdown(payload: Mapping[str, Any]) -> str:
    profiles = ", ".join(item["profile_id"] for item in payload["observations"])
    prompt = (
        "# MYCELIUM — Send to Your Agent\n\n"
        f"Handoff `{payload['handoff_id']}` covers: {profiles}.\n\n"
        "Выполни workflow по порядку. Сначала определи фактический harness, его "
        "версию, текущий config scope и доступные capability. Выбери adapter только "
        "по наблюдаемому evidence. Перед любой внешней правкой покажи точный план, "
        "scope, риск, rollback и способ проверки и дождись подтверждения пользователя. "
        "Не читай и не копируй значения credentials, auth или secrets. Не повторяй "
        "неизвестный внешний эффект вслепую. После doctor верни report.v1.\n\n"
        "При `partial` или `blocked` укажи причину и предложи bounded remediation "
        "с полями `cause`, `scope`, `risk`, `rollback`, `verification` и "
        "`approval_required`. Автоматический цикл исправлений запрещён.\n\n"
        "## Handoff JSON\n\n```json\n"
        + _dumps(payload, pretty=True)
        + "\n```\n"
    )
    return prompt


def _scan_secret_keys(value: Any, path: str = "report") -> None:
    if isinstance(value, Mapping):
        for key, child in value.items():
            normalized = re.sub(r"[^a-z0-9]", "", str(key).lower())
            if any(re.sub(r"[^a-z0-9]", "", part) in normalized for part in SECRET_KEY_PARTS):
                raise SetupContractError(f"Credential-like field is not allowed: {path}.{key}")
            _scan_secret_keys(child, f"{path}.{key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            _scan_secret_keys(child, f"{path}[{index}]")
    elif isinstance(value, str) and any(pattern.search(value) for pattern in SECRET_VALUE_PATTERNS):
        raise SetupContractError(f"Credential-like value is not allowed: {path}")


def _require_text(value: Any, name: str, *, max_length: int = 1024) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > max_length:
        raise SetupContractError(f"{name} must be a non-empty bounded string")
    return value


def _validate_check(check: Any) -> None:
    if not isinstance(check, Mapping) or set(check) - _CHECK_KEYS:
        raise SetupContractError("Invalid report check fields")
    for key in ("id", "evidence_ref"):
        _require_text(check.get(key), f"check.{key}")
    if check.get("status") not in CHECK_STATUSES:
        raise SetupContractError("Invalid report check status")
    if check.get("evidence_kind") not in EVIDENCE_KINDS:
        raise SetupContractError("Invalid report evidence kind")
    if "detail" in check:
        _require_text(check["detail"], "check.detail", max_length=2048)


def _validate_change(change: Any, *, applied: bool) -> None:
    if not isinstance(change, Mapping) or set(change) - _CHANGE_KEYS:
        raise SetupContractError("Invalid report change fields")
    for key in ("id", "scope", "risk", "rollback", "verification", "status"):
        _require_text(change.get(key), f"change.{key}")
    if applied and change.get("approved") is not True:
        raise SetupContractError("Applied change approval must be true")


def _validate_remediation(remediation: Any) -> None:
    if not isinstance(remediation, Mapping) or set(remediation) - _REMEDIATION_KEYS:
        raise SetupContractError("Invalid report remediation fields")
    for key in ("id", "cause", "scope", "risk", "rollback", "verification", "status"):
        _require_text(remediation.get(key), f"remediation.{key}")
    if remediation.get("approval_required") is not True:
        raise SetupContractError("Remediation approval_required must be true")


def _find_handoff(state: Path, handoff_id: str) -> tuple[dict[str, Any], Path]:
    for path in (state / "harness").glob(f"*/handoffs/{handoff_id}.json"):
        value = _read_json(path)
        if value and value.get("schema") == HANDOFF_SCHEMA and value.get("handoff_id") == handoff_id:
            return value, path
    raise SetupContractError("Referenced handoff was not found in MYCELIUM home")


def validate_report(report: Mapping[str, Any], *, state_root: str | Path | None = None) -> dict[str, Any]:
    if not isinstance(report, Mapping) or set(report) != _REPORT_KEYS:
        raise SetupContractError("Report fields do not match report.v1")
    _scan_secret_keys(report)
    if report.get("schema") != REPORT_SCHEMA:
        raise SetupContractError("Unsupported report schema")
    handoff_id = _require_text(report.get("handoff_id"), "handoff_id", max_length=64)
    if not HANDOFF_ID_RE.fullmatch(handoff_id):
        raise SetupContractError("Malformed handoff_id")
    profile_id = _require_text(report.get("profile_id"), "profile_id", max_length=80)
    if report.get("status") not in REPORT_STATUSES:
        raise SetupContractError("Invalid report status")
    if not isinstance(report.get("checks"), list) or not report["checks"]:
        raise SetupContractError("Report checks are required")
    for check in report["checks"]:
        _validate_check(check)
    if not isinstance(report.get("planned_changes"), list):
        raise SetupContractError("planned_changes must be a list")
    if not isinstance(report.get("applied_changes"), list):
        raise SetupContractError("applied_changes must be a list")
    for change in report["planned_changes"]:
        _validate_change(change, applied=False)
    for change in report["applied_changes"]:
        _validate_change(change, applied=True)
    if not isinstance(report.get("remediations"), list):
        raise SetupContractError("remediations must be a list")
    for remediation in report["remediations"]:
        _validate_remediation(remediation)
    if report["status"] in ("partial", "blocked") and not report["remediations"]:
        raise SetupContractError("Partial or blocked reports require remediation")
    _require_text(report.get("next_action"), "next_action")
    if report["applied_changes"]:
        approval = report.get("approval")
        if not isinstance(approval, Mapping) or set(approval) != {"plan_digest", "scopes", "confirmed_by"}:
            raise SetupContractError("Applied changes require approval evidence")
        _require_text(approval.get("plan_digest"), "approval.plan_digest", max_length=128)
        _require_text(approval.get("confirmed_by"), "approval.confirmed_by")
        if not isinstance(approval.get("scopes"), list) or not approval["scopes"]:
            raise SetupContractError("approval.scopes must be a non-empty list")
        for scope in approval["scopes"]:
            _require_text(scope, "approval.scope", max_length=256)
    elif report.get("approval") is not None:
        raise SetupContractError("approval is only allowed when applied_changes is non-empty")
    if report["status"] == "verified" and not any(
        check.get("evidence_kind") == "live" and check.get("status") == "pass"
        for check in report["checks"]
    ):
        raise SetupContractError("Verified report requires a passing live evidence check")
    state = _state_root(state_root)
    handoff, handoff_path = _find_handoff(state, handoff_id)
    valid_profiles = {item["profile_id"] for item in handoff.get("observations", [])}
    if profile_id not in valid_profiles:
        raise SetupContractError("Report profile is outside the handoff scope")
    return dict(report, _handoff_path=str(handoff_path))


def persist_report(report: Mapping[str, Any], *, state_root: str | Path | None = None) -> dict[str, Any]:
    validated = validate_report(report, state_root=state_root)
    state = _state_root(state_root)
    profile_id = validated["profile_id"]
    handoff_id = validated["handoff_id"]
    target = _profile_root(state, profile_id) / "reports" / f"{handoff_id}.json"
    clean = {key: copy.deepcopy(validated[key]) for key in _REPORT_KEYS}
    encoded = (_dumps(clean) + "\n").encode("utf-8")
    existing = _read_json(target)
    if existing is not None:
        if _dumps(existing).encode("utf-8") != encoded.rstrip(b"\n"):
            raise SetupContractError("Report conflict: handoff_id already has another payload")
        return {"schema": REPORT_SCHEMA, "status": clean["status"], "path": str(target), "idempotent": True}
    if not _create_immutable(target, encoded):
        existing = _read_json(target)
        if existing is None or _dumps(existing).encode("utf-8") != encoded.rstrip(b"\n"):
            raise SetupContractError("Report conflict: handoff_id already has another payload")
        return {"schema": REPORT_SCHEMA, "status": clean["status"], "path": str(target), "idempotent": True}
    return {"schema": REPORT_SCHEMA, "status": clean["status"], "path": str(target), "idempotent": False}


def metadata(state_root: str | Path | None, profile_id: str) -> dict[str, Any]:
    state = _state_root(state_root)
    roots = [_profile_root(state, profile_id), _profile_root(state, "_all")]
    handoffs, reports = [], []
    seen = set()
    for root in roots:
        handoff_dir = root / "handoffs"
        for path in sorted(handoff_dir.glob("*.json")) if handoff_dir.is_dir() else ():
            value = _read_json(path)
            hid = value.get("handoff_id") if isinstance(value, dict) else None
            observed = {item.get("profile_id") for item in (value or {}).get("observations", [])}
            if (value and value.get("schema") == HANDOFF_SCHEMA
                    and isinstance(hid, str) and HANDOFF_ID_RE.fullmatch(hid)
                    and (root.name != "_all" or profile_id in observed) and hid not in seen):
                handoffs.append({"handoff_id": hid, "path": str(path)})
                seen.add(hid)
    report_dir = roots[0] / "reports"
    for path in sorted(report_dir.glob("*.json")) if report_dir.is_dir() else ():
        value = _read_json(path)
        hid = value.get("handoff_id") if isinstance(value, dict) else None
        status = value.get("status") if isinstance(value, dict) else None
        if (value and value.get("schema") == REPORT_SCHEMA
                and isinstance(hid, str) and HANDOFF_ID_RE.fullmatch(hid)
                and status in REPORT_STATUSES):
            reports.append({"handoff_id": hid, "status": status, "path": str(path)})
    return {
        "agent_handoffs": handoffs,
        "agent_reports": reports,
        "agent_report_status": reports[-1]["status"] if reports else None,
    }
