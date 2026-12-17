# Changelog

All notable changes to this project are documented in this file.

## [0.1.0] - 2026-12-17

### Added

- systemd service unit parser with sections, comments, continuations and
  `[Service]` directive collection.
- Hardening checks for `NoNewPrivileges`, `ProtectSystem`, `ProtectHome`,
  `PrivateTmp`, `DynamicUser` and root execution.
- Execution checks for temporary paths, relative paths and shell wrappers.
- Single-file and recursive directory audits, text and `--json` output,
  `--strict` mode, tests, CI, tag-driven release workflow and MIT license.
