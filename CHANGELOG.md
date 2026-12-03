# Changelog

All notable changes to this project are documented here. Format: [Keep a Changelog](https://keepachangelog.com/).

## [0.2.3] - 2026-12-02

### Changed
- **The night sky is smooth now, and warm.** The aurora is three soft ribbons of light instead of a grid of
  dots, with a mist of light in the valley and the same fence and horses in front. The everyday sky is warm
  amber and rose; after a catch it turns hot red and brighter; limited is grey, paused is dim.

### Fixed
- **The activity bars were all but invisible.** A day with no decoy reads was drawn as a faint 2-pixel dot,
  so on a quiet machine the graph was a row of specks. A quiet day is now a short, clearly visible bar, any
  activity stands well above it, and today's bar is always lit.

## [0.2.2] - 2026-12-02

### Changed
- **The widget's picture is now the paddock at night.** An aurora of dots flows slowly over two hills; in
  front, a fence and the horse standing in its paddock, with a second horse further off. A quiet night is
  green-blue, a catch turns the sky ember, limited is grey, paused is dim. It replaces the digit-horse and its
  wake. The horse still gallops only for a test or a catch, and Animation off still holds it still.
- **A stats line under the headline:** decoys armed, catches today, and seven small bars showing how often a
  decoy was read on each of the last seven days (new `activity` field in the widget status).

## [0.2.1] - 2026-12-01

### Fixed
- **Windows: the widget window opened but stayed empty and dark.** The page was created inside a window that
  was still hidden, and a WebView2 made that way can load and run without ever painting. The window is now
  shown first, and the page is made visible again whenever it finishes loading.
- A window that still does not paint no longer strands you: the page reports its first painted frame, and
  if that never arrives the window reloads twice, then closes and opens the browser app window instead.
  After two such failures the native window is skipped for that version. What happened is written to
  `~/.paddock/widget.log`.
- The window waits for a guard that has only just started before loading its page.

## [0.2.0] - 2026-12-01

### Changed
- **The Windows widget is its own window.** It no longer borrows an Edge or Chrome app window: Paddock
  hosts the page in a borderless window through WebView2, with its own title strip (drag, minimise, close),
  the Paddock icon in the taskbar and a tray icon. No browser profile, no "sign in to Edge" sheet. Closing
  it tucks it into the tray; the guard keeps running. A Chromium app window remains the fallback
  (`paddock widget --browser` forces it) and the only mode on macOS and Linux.
- **First run happens inside the widget.** The welcome and result message boxes are gone. An unguarded
  widget explains what Paddock does and has one "Set up Paddock" button; a declined permission prompt is
  reported and can be retried or skipped (limited mode).
- **One permission prompt.** `Paddock-Setup.exe` plants the decoys and starts the guard while it is still
  elevated (`paddock setup-arm`), so there is no second prompt on first launch. The licence page is gone.
  Elevation is a plain `ShellExecute` "runas", no longer a hidden PowerShell.
- **Calmer widget animation.** The horse no longer gallops on a loop (a slow cross-fade between poses, with
  digits swapping all over it). At rest it stands (a new standing plate, drawn to match the gallop
  plates), its digits stay put under a drifting light, and the wake flows slowly as one body. It gallops in
  clean frames only during a test or a catch, then stands again. Settings has an Animation switch that holds the picture still.
- **No dashboard button.** The widget has two actions (Run a test, Pause). Settings gained protection
  status with a one-click Fix for limited mode, recent catches and a notifications switch; the browser
  dashboard is a small "Advanced" link.
- **The icon** everywhere on Windows (installer, shortcuts, widget window, tray, dashboard favicon) is the
  Paddock mark from the site's favicon; the brown pixel horse is retired.
- Windows release archives and the installer also carry `paddockw.exe`, the same program built for the
  Windows subsystem, used by the Start menu shortcut and the sign-in tasks so no console window appears.
- README rewritten around install steps, what Windows will show and why, and what Paddock changes.

### Fixed
- **Windows: "Limited" even after accepting the permission prompt.** The File System audit policy was
  switched on through PowerShell, where the braces of the subcategory GUID are a script block; `auditpol`
  received a mangled argument, failed, and the elevated guard fell back to polling. `auditpol` is now run
  directly. The audit rule also names Everyone by SID, so it resolves on non-English Windows.
- `paddock arm` now upgrades a guard that is running in limited mode instead of reporting "already guarding".
- The Chromium fallback window passes `--disable-sync --disable-features=msImplicitSignin`.

### Added
- `/api/widget/setup` and `/api/widget/history`; `guard`, `planted`, `can_setup`, `setup_state`,
  `degraded_reason`, `quiet` and `os` in the widget status payload.
- `make assets` (regenerate the icon and installer art) and `make winres` (optional exe icon resource).

## [0.1.0] - 2026-12-01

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
