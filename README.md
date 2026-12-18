# systemd-audit

[![CI](https://github.com/noahv10fox-byte/systemd-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/noahv10fox-byte/systemd-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

_Version: 0.3.0_

`systemd-audit` reads systemd `.service` unit files offline and reports missing
hardening and dangerous settings: no `NoNewPrivileges`, weak `ProtectSystem`/
`ProtectHome`, `PrivateTmp`, kernel and device protections, root execution,
commands or environment files from temporary paths, shell wrappers, powerful
capabilities (`CAP_SYS_ADMIN`, `CAP_SYS_PTRACE`, ...), `ReadWritePaths` that
weaken `ProtectSystem` and relative `Exec*` paths. It merges `.service.d/*.conf`
drop-in files, just like systemd does.

## Installation

```sh
python -m pip install -e .
systemd-audit --version
```

## Showcase

Input (`demo.service`):

```ini
[Unit]
Description=Weak demo

[Service]
User=root
ExecStart=/bin/sh -c 'echo hello'
ExecStartPre=/tmp/prepare.sh
EnvironmentFile=/tmp/app.env
CapabilityBoundingSet=CAP_SYS_ADMIN CAP_NET_RAW
ReadWritePaths=/etc
```

Run:

```console
$ systemd-audit demo.service
target: demo.service
units: 1
findings: 14
  [high] demo.service: EnvironmentFile loads from a temporary path: /tmp/app.env
  [high] demo.service: ExecStartPre executes from a temporary path: /tmp/prepare.sh
  [medium] demo.service: CapabilityBoundingSet grants CAP_SYS_ADMIN
  [medium] demo.service: NoNewPrivileges is not enabled
  [medium] demo.service: ProtectSystem is not set to full or strict
  [medium] demo.service: service runs as root (User=root)
  [medium] demo.service: ExecStart invokes a shell with -c: /bin/sh -c 'echo hello'
  [medium] demo.service: ReadWritePaths=/etc weakens ProtectSystem for a system directory
  [low] demo.service: PrivateDevices is not enabled
  [low] demo.service: ProtectKernelModules is not enabled
  [low] demo.service: ProtectKernelTunables is not enabled
  [low] demo.service: RestrictSUIDSGID is not enabled
  [low] demo.service: PrivateTmp is not enabled
  [low] demo.service: ProtectHome is not enabled
```

Directory, drop-ins, JSON and CI gate:

```sh
systemd-audit /etc/systemd/system
systemd-audit /lib/systemd/system --json --strict
systemd-audit demo.service --strict
```

- A directory is scanned recursively for `*.service` files. Symlinks and
  non-service files are skipped.
- For each unit, `NAME.service.d/*.conf` files are read in name order and
  merged into the unit. Drop-in paths are listed in JSON under
  `units[].dropins`.
- `--strict` exits with status 2 when there are findings, 1 on read or
  encoding errors and 0 when clean.
- JSON output contains `target`, `units` (path, name, drop-ins, findings),
  `summary` (units, findings, severity counts) and a flat `findings` list.
- Input must be valid UTF-8; binary files are rejected with a clear error.

## Checks

- **Core hardening**: missing or disabled `NoNewPrivileges` (`medium`),
  `ProtectSystem` not `full`/`strict` (`medium`), `ProtectHome` not restrictive
  (`low`), `PrivateTmp` not enabled (`low`), and missing or disabled
  `ProtectKernelTunables`, `ProtectKernelModules`, `PrivateDevices` and
  `RestrictSUIDSGID` (`low` each).
- **Identity**: `User=root`, `User=0`, an empty `User=` that resets to root,
  or no `User=` without `DynamicUser=yes` is `medium` (`root-user`).
- **Execution**: `Exec*` entries must start with an absolute path
  (`relative-exec-path`, `medium`), must not execute from `/tmp`, `/var/tmp`
  or `/dev/shm` (`exec-from-tmp`, `high`) and must not invoke `sh`/`bash`/
  `dash`/`zsh -c` (`shell-wrapper`, `medium`). Leading `-@+!:` prefixes are
  handled.
- **Environment**: `EnvironmentFile` entries under temporary paths are `high`
  (`env-file-tmp`).
- **Capabilities**: `CapabilityBoundingSet` and `AmbientCapabilities`
  allowlists that include `CAP_SYS_ADMIN`, `CAP_SYS_PTRACE`, `CAP_SYS_MODULE`,
  `CAP_DAC_OVERRIDE`, `CAP_DAC_READ_SEARCH`, `CAP_NET_ADMIN`, `CAP_SYS_RAWIO`,
  `CAP_MAC_ADMIN`, `CAP_MAC_OVERRIDE` or `CAP_SYS_TIME` are `medium`
  (`dangerous-capability`). Blacklist form (`~CAP_...`) is not flagged.
- **Writable paths**: `ReadWritePaths` re-opening `/`, `/etc`, `/usr`, `/boot`,
  `/bin`, `/sbin` or `/lib` is `medium` (`writable-system-path`).
- **Parsing**: continuation lines ending in `\`, `#`/`;` comment lines, empty
  assignments and repeated keys are handled. Last value wins for scalar keys,
  as in systemd.

## CI integration (0.3.0)

The audit can run as a CI gate:

```sh
# SARIF 2.1.0 for code scanning dashboards
systemd-audit demo.service --format sarif > systemd-audit.sarif

# Gate only on high findings, hide low findings from reports
systemd-audit demo.service --fail-on high --min-severity medium

# Accept current findings, then fail only on new ones
systemd-audit demo.service --write-baseline baseline.json
systemd-audit demo.service --baseline baseline.json --fail-on medium

# Suppress accepted findings with a code and an optional path glob
printf 'weak-setting sysctl.d/*\n' > .auditignore
systemd-audit demo.service --ignore .auditignore --fail-on high
```

`--fail-on` accepts `none`, `low`, `medium` or `high`; `--strict` still means
"fail on any finding". `--format` accepts `text`, `json` or `sarif`, and
`--json` remains an alias for JSON. Baseline files store stable fingerprints
built from the rule code and message, not line numbers. `.auditignore` lines
use `<code> [path-glob]` and `#` comments.

## Limits

- This is a static heuristic review, not a systemd validator. It does not run
  `systemd-analyze security`, does not resolve templates (`app@.service`),
  `%` specifiers, `Environment=` expansion, `Drop-in` `[Unit]` conditions or
  `~`/`+`/`-` path prefixes on `ReadWritePaths` (the token is stripped).
- Drop-in merging is additive for every key; systemd resets list keys such as
  `ExecStart` with an empty assignment (`ExecStart=`), which this tool does not
  model for list keys. Only `*.conf` drop-ins next to the unit are read; the
  `/run` and `/usr/lib` drop-in search path and `systemctl edit` overrides are
  not followed.
- `CapabilityBoundingSet=` with an empty value (reset to default) is treated
  as no tokens, and capability names are not resolved against the system's
  `capability.h`. A blacklist starting with `~` is skipped entirely, even if
  other capabilities are listed after it.
- The hardening baseline is generic. Services that legitimately run as root
  or need capabilities will produce findings; review each one in context.
- Units in section names other than `[Service]` are not evaluated (timers,
  sockets and mount units are reported only as missing a `[Service]` section
  when passed directly).
- Directory scans read every regular `*.service` file with no size limit, and
  input must be UTF-8.

- - The unit parser reads service directives and local drop-ins only; it does not
  resolve `EnvironmentFile` contents or systemd defaults compiled into the host.

## Development

```sh
python -m ruff check .
python -m ruff format --check .
python -m mypy src
python -m pytest --cov --cov-fail-under=85
```

## License

MIT. See [LICENSE](LICENSE).
