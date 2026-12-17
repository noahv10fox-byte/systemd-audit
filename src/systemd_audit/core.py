"""systemd service unit parsing and hardening checks."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

EXEC_KEYS = (
    "ExecStart",
    "ExecStartPre",
    "ExecStartPost",
    "ExecStop",
    "ExecStopPost",
    "ExecReload",
)
SHELL_RE = re.compile(r"(?:^|[/\s])(?:sh|bash|dash|zsh)\s+-c(?:\s|$)", re.IGNORECASE)
SEVERITY_RANK: dict[str, int] = {"high": 0, "medium": 1, "low": 2}
TRUE_VALUES = {"1", "yes", "true", "on"}
PROTECT_SYSTEM_VALUES = {"1", "yes", "true", "on", "full", "strict"}
PROTECT_HOME_VALUES = {"1", "yes", "true", "on", "tmpfs"}


class SystemdAuditError(ValueError):
    """Raised when an audit target cannot be read."""


@dataclass(frozen=True)
class Finding:
    unit: str
    severity: str
    code: str
    message: str


@dataclass(frozen=True)
class UnitAudit:
    path: str
    name: str
    findings: tuple[Finding, ...]


@dataclass(frozen=True)
class AuditResult:
    target: str
    units: tuple[UnitAudit, ...]
    findings: tuple[Finding, ...]


def _logical_lines(text: str) -> list[str]:
    lines: list[str] = []
    buffer = ""
    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        if stripped.endswith("\\"):
            buffer += stripped[:-1].rstrip() + " "
            continue
        line = (buffer + stripped).strip()
        buffer = ""
        if line:
            lines.append(line)
    if buffer.strip():
        lines.append(buffer.strip())
    return lines


def _parse_service(text: str) -> tuple[dict[str, tuple[str, ...]], bool]:
    directives: dict[str, list[str]] = {}
    section = ""
    service_seen = False
    for line in _logical_lines(text):
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            if section == "Service":
                service_seen = True
            continue
        if section != "Service" or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if not key:
            continue
        directives.setdefault(key, []).append(value.strip())
    return {key: tuple(values) for key, values in directives.items()}, service_seen


def _last(values: tuple[str, ...]) -> str | None:
    for value in reversed(values):
        if value != "":
            return value
    return None


def _is_true(value: str | None) -> bool:
    return value is not None and value.lower() in TRUE_VALUES


def audit_unit(text: str, name: str, path: str) -> UnitAudit:
    """Parse and audit the text of one systemd service unit."""
    directives, service_seen = _parse_service(text)
    findings: list[Finding] = []

    def add(severity: str, code: str, message: str) -> None:
        findings.append(Finding(name, severity, code, message))

    if not service_seen:
        add("medium", "missing-service-section", "unit has no [Service] section")
        return UnitAudit(path=path, name=name, findings=tuple(findings))

    value = _last(directives.get("NoNewPrivileges", ()))
    if value is None:
        add("medium", "missing-no-new-privileges", "NoNewPrivileges is not enabled")
    elif not _is_true(value):
        add(
            "medium",
            "no-new-privileges-disabled",
            f"NoNewPrivileges={value} does not prevent privilege escalation",
        )

    value = _last(directives.get("ProtectSystem", ()))
    if value is None:
        add("medium", "protect-system", "ProtectSystem is not set to full or strict")
    elif value.lower() not in PROTECT_SYSTEM_VALUES:
        add(
            "medium",
            "protect-system",
            f"ProtectSystem={value} does not make the system read-only",
        )

    value = _last(directives.get("ProtectHome", ()))
    if value is None:
        add("low", "protect-home", "ProtectHome is not enabled")
    elif value.lower() not in PROTECT_HOME_VALUES:
        add("low", "protect-home", f"ProtectHome={value} is not restrictive")

    value = _last(directives.get("PrivateTmp", ()))
    if value is None:
        add("low", "private-tmp", "PrivateTmp is not enabled")
    elif not _is_true(value):
        add("low", "private-tmp", f"PrivateTmp={value} is not enabled")

    user = _last(directives.get("User", ()))
    dynamic_user = _is_true(_last(directives.get("DynamicUser", ())))
    if user is not None:
        if user.lower() in {"root", "0"}:
            add("medium", "root-user", "service runs as root (User=root)")
    elif not dynamic_user:
        add("medium", "root-user", "service runs as root (set User= or DynamicUser=yes)")

    for key in EXEC_KEYS:
        for command in directives.get(key, ()):
            command = command.strip()
            if not command:
                continue
            stripped = command.lstrip("-@+!: ")
            parts = stripped.split()
            exec_path = parts[0] if parts else ""
            if not exec_path.startswith("/"):
                add(
                    "medium",
                    "relative-exec-path",
                    f"{key} uses a relative or empty path: {command}",
                )
            elif exec_path in {"/tmp", "/var/tmp", "/dev/shm"} or exec_path.startswith(
                ("/tmp/", "/var/tmp/", "/dev/shm/")
            ):
                add(
                    "high",
                    "exec-from-tmp",
                    f"{key} executes from a temporary path: {exec_path}",
                )
            if SHELL_RE.search(command):
                add("medium", "shell-wrapper", f"{key} invokes a shell with -c: {command}")

    findings.sort(key=lambda item: (SEVERITY_RANK[item.severity], item.code, item.message))
    return UnitAudit(path=path, name=name, findings=tuple(findings))


def _read_file(path: Path) -> UnitAudit:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise SystemdAuditError(f"cannot read {path}: {exc.strerror or exc}") from exc
    return audit_unit(text, path.name, str(path))


def audit_target(target: str) -> AuditResult:
    """Audit one unit file or all *.service files under a directory."""
    path = Path(target)
    if not path.exists():
        raise SystemdAuditError(f"path does not exist: {target}")
    if path.is_dir():
        try:
            children = sorted(
                (child for child in path.rglob("*.service") if child.is_file()),
                key=lambda item: str(item),
            )
        except OSError as exc:
            raise SystemdAuditError(f"cannot list {path}: {exc.strerror or exc}") from exc
        audits = tuple(_read_file(child) for child in children)
    else:
        audits = (_read_file(path),)
    findings = [finding for audit in audits for finding in audit.findings]
    findings.sort(
        key=lambda item: (SEVERITY_RANK[item.severity], item.unit, item.code, item.message)
    )
    return AuditResult(target=target, units=audits, findings=tuple(findings))
