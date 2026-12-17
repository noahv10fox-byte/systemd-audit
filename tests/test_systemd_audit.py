"""Tests for systemd-audit."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from systemd_audit import __version__
from systemd_audit.cli import main
from systemd_audit.core import SystemdAuditError, audit_target, audit_unit

WEAK_UNIT = """\
[Unit]
Description=Weak demo
After=network.target

[Service]
User=root
ExecStart=/bin/sh -c 'echo hello'
ExecStartPre=/tmp/prepare.sh
"""

HARDENED_UNIT = """\
[Unit]
Description=Hardened demo

[Service]
User=app
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
PrivateDevices=yes
RestrictSUIDSGID=yes
ExecStart=/usr/bin/app --serve
"""


def test_weak_unit_findings() -> None:
    audit = audit_unit(WEAK_UNIT, "weak.service", "weak.service")
    codes = [finding.code for finding in audit.findings]
    assert codes == [
        "exec-from-tmp",
        "missing-no-new-privileges",
        "protect-system",
        "root-user",
        "shell-wrapper",
        "missing-private-devices",
        "missing-protect-kernel-modules",
        "missing-protect-kernel-tunables",
        "missing-restrict-suid-sgid",
        "private-tmp",
        "protect-home",
    ]
    assert audit.findings[0].severity == "high"
    assert "ExecStartPre" in audit.findings[0].message
    assert "shell with -c" in audit.findings[4].message


def test_hardened_unit_clean() -> None:
    audit = audit_unit(HARDENED_UNIT, "hardened.service", "hardened.service")
    assert audit.findings == ()


def test_dynamic_user_and_non_root_user() -> None:
    base = """\
[Service]
NoNewPrivileges=true
ProtectSystem=full
ProtectHome=tmpfs
PrivateTmp=1
ProtectKernelTunables=on
ProtectKernelModules=1
PrivateDevices=true
RestrictSUIDSGID=yes
ExecStart=-/usr/bin/app
ExecStart=@/usr/bin/app --second
ExecStart=+/usr/bin/app --third
DynamicUser=yes
"""
    assert audit_unit(base, "dynamic.service", "dynamic.service").findings == ()
    explicit = base + "User=1000\n"
    assert audit_unit(explicit, "explicit.service", "explicit.service").findings == ()
    root = base + "User=0\n"
    codes = [f.code for f in audit_unit(root, "root.service", "root.service").findings]
    assert codes == ["root-user"]


def test_disabled_values() -> None:
    text = """\
[Service]
NoNewPrivileges=no
ProtectSystem=no
ProtectHome=no
PrivateTmp=no
ProtectKernelTunables=no
ProtectKernelModules=no
PrivateDevices=no
RestrictSUIDSGID=no
User=root
ExecStart=/usr/bin/app
"""
    audit = audit_unit(text, "disabled.service", "disabled.service")
    messages = {(finding.code, finding.message) for finding in audit.findings}
    assert (
        "no-new-privileges-disabled",
        "NoNewPrivileges=no does not prevent privilege escalation",
    ) in messages
    assert ("protect-system", "ProtectSystem=no does not make the system read-only") in messages
    assert ("protect-home", "ProtectHome=no is not restrictive") in messages
    assert ("private-tmp", "PrivateTmp=no is not enabled") in messages
    assert ("root-user", "service runs as root (User=root)") in messages
    assert len(audit.findings) == 9


def test_missing_service_section() -> None:
    audit = audit_unit("[Unit]\nDescription=Timer only\n", "timer.service", "timer.service")
    assert [(finding.code, finding.severity) for finding in audit.findings] == [
        ("missing-service-section", "medium")
    ]


def test_continuation_comments_and_empty_exec() -> None:
    text = """\
; leading comment
[Service]
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
PrivateDevices=yes
RestrictSUIDSGID=yes
User=app
ExecStart=
ExecStart=/usr/bin/app \\
  --flag
# trailing comment
"""
    audit = audit_unit(text, "continued.service", "continued.service")
    assert audit.findings == ()


def test_relative_exec_path_and_shell_variants() -> None:
    text = """\
[Service]
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
PrivateDevices=yes
RestrictSUIDSGID=yes
DynamicUser=yes
ExecStart=relative-app --flag
ExecReload=/usr/bin/env bash -c 'reload'
ExecStartPost=/dev/shm/hook
"""
    audit = audit_unit(text, "exec.service", "exec.service")
    codes = [finding.code for finding in audit.findings]
    assert codes == ["exec-from-tmp", "relative-exec-path", "shell-wrapper"]
    assert (
        audit.findings[1].message == "ExecStart uses a relative or empty path: relative-app --flag"
    )


def test_directory_recursive_and_non_service_files(tmp_path: Path) -> None:
    units = tmp_path / "units"
    nested = units / "nested"
    nested.mkdir(parents=True)
    (units / "weak.service").write_text(WEAK_UNIT)
    (nested / "hardened.service").write_text(HARDENED_UNIT)
    (units / "notes.txt").write_text("not a unit")
    (units / "timer.timer").write_text("[Timer]\nOnCalendar=daily\n")
    result = audit_target(str(units))
    assert [audit.name for audit in result.units] == ["hardened.service", "weak.service"]
    assert len(result.findings) == 11
    assert all(finding.unit == "weak.service" for finding in result.findings)


def test_empty_directory_and_single_timer_file(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    result = audit_target(str(empty))
    assert result.units == ()
    assert result.findings == ()
    timer = tmp_path / "demo.timer"
    timer.write_text("[Timer]\nOnCalendar=daily\n")
    single = audit_target(str(timer))
    assert len(single.units) == 1
    assert single.findings[0].code == "missing-service-section"


def test_cli_text_json_strict_and_version(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / "weak.service"
    target.write_text(WEAK_UNIT)
    assert main([str(target)]) == 0
    out = capsys.readouterr().out
    assert "units: 1" in out
    assert "findings: 11" in out
    assert (
        "[high] weak.service: ExecStartPre executes from a temporary path: /tmp/prepare.sh" in out
    )
    assert main([str(target), "--strict"]) == 2
    capsys.readouterr()
    assert main([str(target), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["summary"] == {"units": 1, "findings": 11, "high": 1, "medium": 4, "low": 6}
    assert data["units"][0]["name"] == "weak.service"
    assert data["findings"][0]["code"] == "exec-from-tmp"
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert str(exc.value.code) == "0"
    assert capsys.readouterr().out.strip() == f"systemd-audit {__version__}"


def test_clean_cli_strict_and_missing_target(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / "hardened.service"
    target.write_text(HARDENED_UNIT)
    assert main([str(target), "--strict"]) == 0
    assert "findings: 0" in capsys.readouterr().out
    missing = tmp_path / "missing.service"
    with pytest.raises(SystemdAuditError, match="path does not exist"):
        audit_target(str(missing))
    assert main([str(missing)]) == 1
    assert "error: path does not exist" in capsys.readouterr().err


def test_capabilities_env_files_and_writable_paths() -> None:
    text = """\
[Service]
User=app
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
PrivateDevices=yes
RestrictSUIDSGID=yes
ExecStart=/usr/bin/app
CapabilityBoundingSet=CAP_SYS_ADMIN CAP_NET_RAW
AmbientCapabilities=CAP_NET_ADMIN
EnvironmentFile=-/tmp/app.env /etc/app.env
ReadWritePaths=/etc /srv
"""
    audit = audit_unit(text, "caps.service", "caps.service")
    pairs = [(finding.code, finding.severity, finding.message) for finding in audit.findings]
    assert ("dangerous-capability", "medium", "CapabilityBoundingSet grants CAP_SYS_ADMIN") in pairs
    assert ("dangerous-capability", "medium", "AmbientCapabilities grants CAP_NET_ADMIN") in pairs
    assert (
        "env-file-tmp",
        "high",
        "EnvironmentFile loads from a temporary path: /tmp/app.env",
    ) in pairs
    assert (
        "writable-system-path",
        "medium",
        "ReadWritePaths=/etc weakens ProtectSystem for a system directory",
    ) in pairs
    assert len(pairs) == 4
    safe_list = text.replace(
        "CapabilityBoundingSet=CAP_SYS_ADMIN CAP_NET_RAW",
        "CapabilityBoundingSet=~CAP_SYS_ADMIN",
    ).replace("AmbientCapabilities=CAP_NET_ADMIN", "ReadWritePaths=/srv")
    safe_list = safe_list.replace("ReadWritePaths=/etc /srv", "ReadWritePaths=/srv")
    safe_audit = audit_unit(safe_list, "safe.service", "safe.service")
    assert [f.code for f in safe_audit.findings] == ["env-file-tmp"]


def test_empty_user_resets_to_root() -> None:
    text = """\
[Service]
User=app
User=
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
PrivateDevices=yes
RestrictSUIDSGID=yes
ExecStart=/usr/bin/app
"""
    audit = audit_unit(text, "reset.service", "reset.service")
    assert [(f.code, f.message) for f in audit.findings] == [
        ("root-user", "service runs as root (User= is empty and resets to root)")
    ]


def test_dropin_files_merge_with_unit(tmp_path: Path) -> None:
    units = tmp_path / "units"
    dropin_dir = units / "app.service.d"
    dropin_dir.mkdir(parents=True)
    (units / "app.service").write_text("[Service]\nExecStart=/usr/bin/app\n", encoding="utf-8")
    (dropin_dir / "10-hardening.conf").write_text(
        "[Service]\nUser=app\nNoNewPrivileges=yes\nProtectSystem=strict\n"
        "ProtectHome=yes\nPrivateTmp=yes\nProtectKernelTunables=yes\n"
        "ProtectKernelModules=yes\nPrivateDevices=yes\nRestrictSUIDSGID=yes\n",
        encoding="utf-8",
    )
    (dropin_dir / "20-extra.conf").write_text(
        "[Service]\nEnvironmentFile=/tmp/override.env\n", encoding="utf-8"
    )
    result = audit_target(str(units))
    assert len(result.units) == 1
    unit = result.units[0]
    assert unit.dropins == (
        str(dropin_dir / "10-hardening.conf"),
        str(dropin_dir / "20-extra.conf"),
    )
    assert [(f.code, f.severity) for f in unit.findings] == [("env-file-tmp", "high")]

    single = audit_target(str(units / "app.service"))
    assert len(single.units[0].dropins) == 2
    assert single.units[0].findings[0].code == "env-file-tmp"

    from systemd_audit.report import report_to_dict

    data = report_to_dict(single)
    assert len(data["units"][0]["dropins"]) == 2


def test_binary_file_symlinks_and_corrupt_text(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    binary = tmp_path / "bad.service"
    binary.write_bytes(b"\xff\xfe\x00[Service]\n")
    with pytest.raises(SystemdAuditError, match="not valid UTF-8"):
        audit_target(str(binary))
    assert main([str(binary)]) == 1
    assert "not valid UTF-8" in capsys.readouterr().err

    units = tmp_path / "units"
    units.mkdir()
    (units / "real.service").write_text("[Unit]\nDescription=Real\n", encoding="utf-8")
    (units / "link.service").symlink_to(units / "real.service")
    result = audit_target(str(units))
    assert [unit.name for unit in result.units] == ["real.service"]


def test_fuzz_random_unit_text_never_crashes() -> None:
    import random

    rng = random.Random(31337)
    alphabet = "abc[]= /\\@+-!~:_;\t\n#0123456789"
    for _ in range(300):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 260)))
        audit = audit_unit(text, "fuzz.service", "fuzz")
        assert all(f.unit == "fuzz.service" for f in audit.findings)
