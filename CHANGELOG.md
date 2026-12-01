# Changelog

All notable changes to this project are documented here. Format: [Keep a Changelog](https://keepachangelog.com/).

## [0.1.0] - unreleased

First public release.

### Added
- The everyday app is now a **desktop widget**: `paddock widget` opens a compact 340x460 window (the new
  `/widget` page of the local dashboard) in app mode of Edge, Chrome or Brave with its own browser profile, no
  GUI toolkit, no cgo. A pixel horse shows five moods (calm, alert, caught, degraded, off), the last
  catch with its process chain and a details panel (copy the caught card, export evidence), and Test it /
  Disarm / Full dashboard buttons. Flags: `--corner br|bl|tr|tl`, `--no-topmost`, `--at-login on|off`.
  Windows keeps it above other windows; it remembers where you put it (`widget.json`).
- The Windows double-click app and the Start Menu shortcut now open the widget instead of the full
  dashboard; `paddock ui` still opens the dashboard (`paddock ui --widget` is an alias for `paddock widget`).
  New config fields `widget_at_login`, `widget_corner`, `widget_topmost`; the installer's "show the widget
  when I sign in" task registers a non-elevated "Paddock Widget" logon task.
- `/api/widget/{status,test,arm,settings,geometry}` endpoints (same token, cookie, Host and CSRF rules as
  the rest of the dashboard). The widget's Disarm pauses recording (decoys stay planted) until you Arm
  again or the guard restarts.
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
