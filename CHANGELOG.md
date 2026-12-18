# Changelog

All notable changes to this project are documented in this file.

## [0.3.0] - 2026-12-17

### Added

- Added `permissions-start-only` (`PermissionsStartOnly=true`) and
  `namespaces-unrestricted` (`RestrictNamespaces=no`).
- Added SARIF 2.1.0 output, severity thresholds (`--fail-on`, `--min-severity`),
  JSON baselines (`--write-baseline`, `--baseline`) and `.auditignore`
  suppression (`--ignore`).
- Tests for the new checks and for the CI gate: SARIF structure, baselines,
  ignore rules, severity thresholds and error handling.

## [0.2.0] - 2026-12-17

### Added

- Drop-in support: `NAME.service.d/*.conf` files are merged into the unit in
  name order and listed in the JSON report.
- New checks: dangerous capabilities in `CapabilityBoundingSet` and
  `AmbientCapabilities`, temporary `EnvironmentFile` paths, `ReadWritePaths`
  that re-open system directories and missing `ProtectKernelTunables`,
  `ProtectKernelModules`, `PrivateDevices` and `RestrictSUIDSGID`.
- Empty `User=` reset detection (`root-user`).
- `systemd_audit.__main__` so `python -m systemd_audit` works.

### Changed

- Symlinks are skipped during directory scans.
- Input is decoded as strict UTF-8; binary files give a clear error.
- Empty assignments are kept for scalar directives so resets are honored.

### Tests

- Added tests for capabilities, environment files, writable paths, `User=`
  reset, drop-in merging, symlink skipping, binary input and a 300-case random
  fuzz loop.

## [0.1.0] - 2026-12-16

### Added

- Offline audit of systemd service units for missing `NoNewPrivileges`,
  `ProtectSystem`, `ProtectHome`, `PrivateTmp`, root user, temporary and
  relative `Exec*` paths and shell wrappers.
- Text and JSON reports, `--strict` exit code, continuation-line handling.
- Tests, CI, tag-driven release workflow and MIT license.
