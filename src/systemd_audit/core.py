"""systemd service unit parsing and hardening checks."""

from __future__ import annotations

import re
from collections.abc import Callable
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
TMP_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/")
DANGEROUS_CAPABILITIES = {
    "CAP_DAC_OVERRIDE",
    "CAP_DAC_READ_SEARCH",
    "CAP_MAC_ADMIN",
    "CAP_MAC_OVERRIDE",
    "CAP_NET_ADMIN",
    "CAP_SYS_ADMIN",
    "CAP_SYS_MODULE",
    "CAP_SYS_PTRACE",
    "CAP_SYS_RAWIO",
    "CAP_SYS_TIME",
}
WRITABLE_SYSTEM_PATHS = {"/", "/etc", "/usr", "/boot", "/bin", "/sbin", "/lib"}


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
    dropins: tuple[str, ...] = ()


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


def _merge(
    base: dict[str, tuple[str, ...]], override: dict[str, tuple[str, ...]]
) -> dict[str, tuple[str, ...]]:
    merged = dict(base)
    for key, values in override.items():
        merged[key] = merged.get(key, ()) + values
    return merged


def _last(values: tuple[str, ...]) -> str | None:
    return values[-1] if values else None


def _is_true(value: str | None) -> bool:
    return value is not None and value.lower() in TRUE_VALUES


def _check_directive_presence(
    add: Callable[[str, str, str], None],
    directives: dict[str, tuple[str, ...]],
) -> None:
    checks = (
        ("ProtectKernelTunables", "missing-protect-kernel-tunables", "ProtectKernelTunables"),
        ("ProtectKernelModules", "missing-protect-kernel-modules", "ProtectKernelModules"),
        ("PrivateDevices", "missing-private-devices", "PrivateDevices"),
        ("RestrictSUIDSGID", "missing-restrict-suid-sgid", "RestrictSUIDSGID"),
    )
    for key, code, label in checks:
        value = _last(directives.get(key, ()))
        if value is None:
            add("low", code, f"{label} is not enabled")
        elif not _is_true(value):
            add("low", code, f"{label}={value} is not enabled")


def _capability_tokens(values: tuple[str, ...]) -> list[str]:
    tokens: list[str] = []
    for value in values:
        tokens.extend(token for token in value.replace("\t", " ").split() if token)
    return tokens


def audit_unit(
    text: str,
    name: str,
    path: str,
    dropin_texts: tuple[tuple[str, str], ...] = (),
) -> UnitAudit:
    """Parse and audit the text of one systemd service unit plus optional drop-ins."""
    directives, service_seen = _parse_service(text)
    dropins: list[str] = []
    for dropin_path, dropin_text in dropin_texts:
        extra, extra_service = _parse_service(dropin_text)
        if extra_service:
            directives = _merge(directives, extra)
            dropins.append(dropin_path)
    findings: list[Finding] = []
    if not service_seen:
        findings.append(
            Finding(name, "medium", "missing-service-section", "unit has no [Service] section")
        )
        return UnitAudit(path=path, name=name, findings=tuple(findings))

    def add(severity: str, code: str, message: str) -> None:
        findings.append(Finding(name, severity, code, message))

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

    _check_directive_presence(add, directives)

    if _is_true(_last(directives.get("PermissionsStartOnly", ()))):
        add(
            "medium",
            "permissions-start-only",
            "PermissionsStartOnly=true runs ExecStartPre as root and is deprecated",
        )
    value = _last(directives.get("RestrictNamespaces", ()))
    if value is not None and value.strip().lower() in {"no", "false", "0"}:
        add(
            "medium", "namespaces-unrestricted", f"RestrictNamespaces={value} allows all namespaces"
        )

    user = _last(directives.get("User", ()))
    dynamic_user = _is_true(_last(directives.get("DynamicUser", ())))
    if user is not None and user.lower() in {"root", "0"}:
        add("medium", "root-user", "service runs as root (User=root)")
    elif (user is None or user == "") and not dynamic_user:
        if user == "":
            add("medium", "root-user", "service runs as root (User= is empty and resets to root)")
        else:
            add("medium", "root-user", "service runs as root (set User= or DynamicUser=yes)")

    for key in ("CapabilityBoundingSet", "AmbientCapabilities"):
        tokens = _capability_tokens(directives.get(key, ()))
        if not tokens or tokens[0].startswith("~"):
            continue
        bad = sorted({token.upper() for token in tokens} & DANGEROUS_CAPABILITIES)
        for capability in bad:
            add(
                "medium",
                "dangerous-capability",
                f"{key} grants {capability}",
            )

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
                TMP_PREFIXES
            ):
                add(
                    "high",
                    "exec-from-tmp",
                    f"{key} executes from a temporary path: {exec_path}",
                )
            if SHELL_RE.search(command):
                add("medium", "shell-wrapper", f"{key} invokes a shell with -c: {command}")

    for value in directives.get("EnvironmentFile", ()):
        for filename in value.lstrip("-").split():
            if filename.startswith(TMP_PREFIXES):
                add(
                    "high",
                    "env-file-tmp",
                    f"EnvironmentFile loads from a temporary path: {filename}",
                )

    for value in directives.get("ReadWritePaths", ()):
        for token in value.split():
            cleaned = token.lstrip("+-")
            if cleaned.rstrip("/") == "" and cleaned.startswith("/"):
                cleaned = "/"
            if cleaned in WRITABLE_SYSTEM_PATHS:
                add(
                    "medium",
                    "writable-system-path",
                    f"ReadWritePaths={token} weakens ProtectSystem for a system directory",
                )

    findings.sort(key=lambda item: (SEVERITY_RANK[item.severity], item.code, item.message))
    return UnitAudit(path=path, name=name, findings=tuple(findings), dropins=tuple(dropins))


def _read_text(path: Path) -> str:
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise SystemdAuditError(f"cannot read {path}: {exc.strerror or exc}") from exc
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise SystemdAuditError(f"cannot read {path}: not valid UTF-8 text") from exc


def _dropin_files(unit_path: Path) -> list[Path]:
    dropin_dir = unit_path.parent / f"{unit_path.name}.d"
    if not dropin_dir.is_dir():
        return []
    try:
        return sorted(
            (
                child
                for child in dropin_dir.glob("*.conf")
                if child.is_file() and not child.is_symlink()
            ),
            key=lambda item: item.name,
        )
    except OSError as exc:
        raise SystemdAuditError(f"cannot list {dropin_dir}: {exc.strerror or exc}") from exc


def _audit_file(path: Path) -> UnitAudit:
    text = _read_text(path)
    dropin_texts = tuple((str(dropin), _read_text(dropin)) for dropin in _dropin_files(path))
    return audit_unit(text, path.name, str(path), dropin_texts=dropin_texts)


def audit_target(target: str) -> AuditResult:
    """Audit one unit file or all *.service files under a directory."""
    path = Path(target)
    if not path.exists():
        raise SystemdAuditError(f"path does not exist: {target}")
    if path.is_dir():
        try:
            children = sorted(
                (
                    child
                    for child in path.rglob("*.service")
                    if child.is_file() and not child.is_symlink()
                ),
                key=lambda item: str(item),
            )
        except OSError as exc:
            raise SystemdAuditError(f"cannot list {path}: {exc.strerror or exc}") from exc
        audits = tuple(_audit_file(child) for child in children)
    else:
        audits = (_audit_file(path),)
    findings = [finding for audit in audits for finding in audit.findings]
    findings.sort(
        key=lambda item: (SEVERITY_RANK[item.severity], item.unit, item.code, item.message)
    )
    return AuditResult(target=target, units=audits, findings=tuple(findings))
