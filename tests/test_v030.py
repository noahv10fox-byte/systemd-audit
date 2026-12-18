"""Tests for 0.3.0 features."""

from __future__ import annotations

from systemd_audit.core import audit_unit

UNIT = """[Service]
ExecStart=/bin/true
PermissionsStartOnly=true
RestrictNamespaces=no
"""


def test_v030_weakened_service_options() -> None:
    result = audit_unit(UNIT, "demo.service", "demo.service")
    codes = {f.code for f in result.findings}
    assert "permissions-start-only" in codes
    assert "namespaces-unrestricted" in codes
    clean = audit_unit(
        "[Service]\nExecStart=/bin/true\nRestrictNamespaces=yes\n", "ok.service", "ok.service"
    )
    assert all(
        f.code not in {"permissions-start-only", "namespaces-unrestricted"} for f in clean.findings
    )
