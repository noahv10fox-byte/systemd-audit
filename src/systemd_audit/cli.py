"""Command-line interface for systemd-audit."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence

from . import __version__
from .core import SystemdAuditError, audit_target
from .report import render_text, report_to_dict


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="systemd-audit",
        description="Audit systemd service unit files offline for missing hardening.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("target", help="systemd unit file or directory with *.service files")
    parser.add_argument("--json", action="store_true", help="emit the audit as JSON")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="exit with status 2 when the audit has findings",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        result = audit_target(args.target)
    except SystemdAuditError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(report_to_dict(result), indent=2))
    else:
        print(render_text(result))
    if args.strict and result.findings:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
