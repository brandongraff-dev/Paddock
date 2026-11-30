# Changelog

All notable changes to this project are documented here. Format: [Keep a Changelog](https://keepachangelog.com/).

## [0.1.0] - unreleased

First public release.

### Added
- `arm` / `disarm`: plant and remove decoys (SSH key, AWS, kubeconfig, `.env` + `deploy.sh`, wallet,
  recovery codes). Create-only, manifest-tracked, hash-verified removal.
- Per-OS watchers: Linux fanotify (inotify/poll fallback), macOS `eslogger` (poll fallback),
  Windows audit log event 4663 (poll fallback).
- Process-chain attribution with severity, a 24-hour learning mode, and `allow` rules.
- `test` drill, `demo` tour, `status`, `doctor`, `card`, `export`, `replay`.
- Fake world: SSH, AWS-style HTTP and Postgres on loopback; recorded, replayable sessions; `.cast` export;
  scripted improviser with opt-in user-key LLM.
- Local dashboard on `127.0.0.1` behind a per-install token.
- Windows double-click app and Inno Setup installer; install scripts for Unix and PowerShell;
  Homebrew, Scoop and winget manifests; the openpaddock.dev site.

### Security
- Symlink-refusing state writes, lock-file based daemon liveness, admin-owned service binary,
  redacted-by-default cards and exports, capped fake-world resources.

### Known limitations
- macOS and Windows code paths are compiled and unit-tested but not yet run on real machines.
- No code-signing certificate yet (SmartScreen / Gatekeeper will warn).
