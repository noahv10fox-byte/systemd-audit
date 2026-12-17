# systemd-audit

[![CI](https://github.com/noahv10fox-byte/systemd-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/noahv10fox-byte/systemd-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

_Version: 0.1.0_

`systemd-audit` reads systemd service unit files offline and reports missing
sandboxing directives and risky execution settings. It accepts one unit file
or a directory, where it finds all `*.service` files recursively. It emits
text or JSON and uses only the Python standard library.

## Installation

```sh
python -m pip install -e .
systemd-audit --version
```

Development dependencies:

```sh
python -m pip install -e ".[dev]"
```

## Example

With a sample unit file named `demo.service`:

```ini
[Unit]
Description=Weak demo

[Service]
User=root
ExecStart=/bin/sh -c 'echo hello'
ExecStartPre=/tmp/prepare.sh
```

running the tool prints:

```text
$ systemd-audit demo.service
target: demo.service
units: 1
findings: 7
  [high] demo.service: ExecStartPre executes from a temporary path: /tmp/prepare.sh
  [medium] demo.service: NoNewPrivileges is not enabled
  [medium] demo.service: ProtectSystem is not set to full or strict
  [medium] demo.service: service runs as root (User=root)
  [medium] demo.service: ExecStart invokes a shell with -c: /bin/sh -c 'echo hello'
  [low] demo.service: PrivateTmp is not enabled
  [low] demo.service: ProtectHome is not enabled
```

Emit JSON:

```sh
systemd-audit /etc/systemd/system --json
```

The JSON object contains `target`, `units` (each with `path`, `name` and
`findings`), a `summary` and a flat `findings` list.

Use `--strict` to return exit status 2 when the audit has findings:

```sh
systemd-audit /etc/systemd/system --strict
```

## What is checked

- **Unit parsing**: sections and `Key=Value` lines in `[Service]`. Blank
  lines, comments starting with `#` or `;`, and backslash line continuations
  are handled. Values outside `[Service]` are ignored.
- **`NoNewPrivileges`** (medium): missing, or set to a false value.
- **`ProtectSystem`** (medium): missing, or not one of `yes`, `true`, `full`,
  `strict`, `on` or `1`.
- **`ProtectHome`** (low): missing, or not one of `yes`, `true`, `tmpfs`, `on`
  or `1`.
- **`PrivateTmp`** (low): missing or not enabled.
- **`User`** (medium): runs as root when `User=root` or `User=0` is set, or
  when `User=` is absent and `DynamicUser=yes` is not enabled.
- **Execution directives** (`ExecStart`, `ExecStartPre`, `ExecStartPost`,
  `ExecStop`, `ExecStopPost`, `ExecReload`):
  - `exec-from-tmp` (high): path under `/tmp`, `/var/tmp` or `/dev/shm`.
  - `relative-exec-path` (medium): executable path is relative or empty.
  - `shell-wrapper` (medium): command invokes `sh`, `bash`, `dash` or `zsh`
    with `-c`.
- **Missing section** (medium): the file has no `[Service]` section.
- **Systemd command prefixes**: leading `-`, `@`, `+`, `!` and `:` prefixes
  are stripped before the executable path is checked.

Findings are ordered by severity (high, medium, low), then unit, code and
message.

## Limits

- This is a static text audit. It does not call `systemctl`, load unit
  drop-ins, merge vendor defaults, evaluate specifiers or environment files,
  or check whether directives are valid for the installed systemd version.
- Only `*.service` files are collected in directory mode. Templates and
  instances such as `foo@.service` are read as plain text and no instance
  overrides are resolved.
- Empty assignments do not reset earlier values in this parser. For scalar
  directives the last non-empty value is used; empty `Exec*` entries are
  skipped.
- Only the directives listed above are checked. Other useful hardening such as
  `CapabilityBoundingSet`, `RestrictAddressFamilies`, `SystemCallFilter`,
  `ReadWritePaths` and `ProtectKernel*` is not evaluated.
- The shell-wrapper check is a text pattern for a shell name followed by `-c`.
  It does not parse shell quoting, scripts run through other interpreters, or
  commands built by wrappers.
- A missing hardening directive is not always a defect: services that need
  broad access can require weaker settings. Review each finding in context.
- Directory traversal reads files as UTF-8 with replacement characters and
  does not verify ownership or permissions of unit files.
- `--strict` returns status 2 for any finding, including low-severity ones.
  It returns 0 when the audit has no findings and 1 for input errors.

## Development

```sh
python -m ruff check .
python -m ruff format --check .
python -m mypy src
python -m pytest --cov --cov-fail-under=85
```

## License

MIT. See [LICENSE](LICENSE).
