# Changelog

All notable changes to Kalo are documented in this file.

The format is based on [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.6] - 2026-12-24

### Changed

- Switched the macOS CI job to the `macos-15-intel` hosted runner to avoid
  repeated arm64 runner acquisition failures; the universal application bundle
  still builds both `x86_64` and `aarch64` targets.
- Package version is now 0.1.6.

## [0.1.5] - 2026-12-24

### Changed

- Added per-job timeouts to the GitHub Actions workflow so a stalled platform
  job cannot block the rolling release indefinitely.
- Package version is now 0.1.5.

## [0.1.4] - 2026-12-24

### Changed

- Hardened the GitHub Actions workflow: Cargo clippy/test commands run with
  `--locked` on Linux, Windows and macOS, fuzz sources are checked with
  rustfmt, `cargo-fuzz` is pinned to 0.13.2, and new pushes to `main` no longer
  cancel an in-progress release run.
- Package version is now 0.1.4.

## [0.1.3] - 2026-12-23

### Changed

- Reworked the desktop UI with a rectilinear, low-radius visual language:
  squared panels, cards, chips, badges, tiles, status markers and nested-frame
  hero motif; tighter spacing and shadows.
- Centered button labels horizontally and vertically, including the primary
  send action and compact controls; added optical alignment for fixed-size icon
  tiles; reserved scrollbar spacing so right-aligned labels stay clear.
- Fixed the device list viewport so complete device rows are visible instead of
  clipped avatars and selection markers.
- Package version is now 0.1.3.

## [0.1.2] - 2026-12-23

### Changed

- Clarified macOS receiver documentation and status text: Kalo does not
  implement a native macOS OPP receiver, while public IOBluetooth OBEX server
  primitives exist and still need prototype validation before replacing the
  system Bluetooth Sharing guidance.
- Package version is now 0.1.2.

## [0.1.1] - 2026-12-23

### Added

- Pairing fingerprint verification: a four-object `KALOPAIR2` exchange with an
  8-digit code derived from the SPAKE2 session, the signed transcript and both
  Ed25519 identities. Both users must compare and confirm the code before trust
  or ratchet state is persisted; legacy `KALOPAIR1` objects are rejected and
  existing paired devices keep their pinned trust and chains.
- A native Windows notification-area icon with Open/Quit actions, a live
  status tooltip, close-to-tray fallback and Explorer-restart recovery.
- An opt-in Linux virtual-adapter harness (`scripts/e2e-virtual.sh`) for one
  end-to-end CLI OPP transfer with isolated configuration, private D-Bus/BlueZ/
  obexd services and cleanup.

### Changed

- Package version is now 0.1.1.
- README, SECURITY.md, TODO.md and Windows packaging notes document the
  pairing confirmation flow, Windows tray icon and virtual-adapter harness.

### Security

- Updated `serde_json` from 1.0.154 to 1.0.157 for `RUSTSEC-2026-0649`,
  `RUSTSEC-2026-0650` and `RUSTSEC-2026-0659`, which affect JSON parsing of
  untrusted input. `cargo audit` reports no vulnerabilities.
