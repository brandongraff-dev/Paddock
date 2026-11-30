# Platforms and watchers

Honest summary: **Linux is verified end to end. macOS and Windows compile, vet and pass unit tests, but
the watcher paths have not yet run on real machines.** Please report what you see (`paddock doctor`).

| OS | Best backend | Needs | Degrades to |
| --- | --- | --- | --- |
| Linux | fanotify (names the pid) | root | inotify (no pid), then poll |
| macOS 13+ | `eslogger open` | root and Full Disk Access for the host app | poll (atime) |
| Windows | SACL audit entry on each decoy plus Security event 4663 via `wevtutil` | Administrator | poll (atime) |

## Linux (verified)

- Spike result: fanotify as root reports pid of the reader; `paddock test` named the full chain
  (`pdk test > ... > pdk <- read the decoy`) in repeated drills. Log hash chain stayed intact.
- A reader that exits before the 200 ms process-table refresh can arrive unnamed. Paddock keeps its
  test thief alive 400 ms; real fast readers are shown as "UNRATED". `FAN_OPEN_PERM` would fix this and is
  not implemented (risky without a real-host test matrix).
- The decoder checks the fanotify metadata version/length and falls back to inotify on mismatch.
- On inotify and poll, the pid is unknown; status/doctor reads are suppressed while the self-read window is open.
- Not run here: the systemd install, and the non-root flow (sudo/pkexec prompt, inotify/poll fallback).
  The unit uses `ProtectSystem=strict`, `ProtectHome=read-only` and a capability bounding set that still
  needs a check under real systemd.

## macOS (unverified)

- Uses the built-in `eslogger` (macOS 13+). The terminal or app launching the daemon needs Full Disk Access.
- `paddock doctor` explains what is missing. Install is a launchd daemon in `/Library/LaunchDaemons`,
  binary copied to `/Library/PrivilegedHelperTools/paddock`.
- Untested: eslogger JSON parsing against live output, launchd bootout/bootstrap, osascript notifications.

## Windows (unverified)

- Watcher sets a SACL (Everyone, ReadData, success) per decoy, enables the File System audit subcategory
  by GUID (locale independent) and tails event 4663. **Disarm removes the per-file SACLs but leaves the
  audit policy on**, because Paddock cannot know the previous state.
- Service is a per-user scheduled task registered with `Register-ScheduledTask` (no time limit, runs on
  battery, restarts on failure, hidden). Binary copied to `%ProgramFiles%\Paddock`.
- Untested: SACL and 4663 on a real box, UAC flow, the double-click app, the Inno installer
  (`runasoriginaluser` and `{code:}` usage are best readings of the docs).
- Both `windows/amd64` and `windows/arm64` exes build and are valid PE files.

## Desktop notifications

Linux needs `notify-send`; macOS uses `osascript`; Windows uses PowerShell toast helpers. A missing helper
is logged and the guard carries on.
