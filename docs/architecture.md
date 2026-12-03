# Architecture

Paddock is one Go binary (`paddock`) that is both the CLI and the background guard (`paddock daemon`).

## Components

| Package | Job |
| --- | --- |
| `cmd/paddock` | CLI commands, elevation, the Windows double-click app |
| `internal/planter` | Create decoys, write `manifest.json`, verified disarm |
| `internal/watch` | Per-OS backends emitting `event.Bite` (path, pid, time) |
| `internal/attrib` | Resolve pid to process chain, classify severity |
| `internal/daemon` | The guard: pipeline, learning mode, allow rules, state dir, lock, dashboard host |
| `internal/store` | Append-only, hash-chained catch log (`catches.jsonl`) |
| `internal/notify` | Terminal banner, desktop toast, optional webhook (token-stripped) |
| `internal/card` | SVG/HTML "CAUGHT" cards, redaction |
| `internal/fakeworld` | Fake SSH / HTTP / Postgres, scripted and LLM improvisers, session recorder, `.cast` export |
| `internal/dash` | Dashboard API and embedded UI (loopback, token), including the `/widget` page and `/api/widget/*` |
| `internal/widget` | Opens the widget: picks Edge/Chrome/Brave, builds app-mode args, corner math, remembered position, always-on-top (Windows) |
| `internal/svc` | systemd / launchd / scheduled-task install, admin-owned binary copy |
| `internal/sim` | The harmless fake thief used by `paddock test` |
| `internal/safefs` | Symlink-refusing file IO, atomic writes, cross-process locks |
| `internal/config`, `internal/event` | Shared contract: paths, settings, types |

## Data flow

```
 decoy file read by process P
        |
  watch (fanotify / eslogger / 4663)  --> Bite{path, pid}
        |
  daemon pipeline: self-read window? allow-listed? learning mode? dedupe (5 s)? rate caps
        |
  attrib: pid -> chain (P <- parent <- ...), severity by parentage
        |
  store.Append (hash chain) --> notify (terminal / toast / webhook) --> dash (SSE)
        |
  fakeworld: thief follows breadcrumbs to 127.0.0.1 -> session recorded, linked to the catch
```

## The widget

`paddock widget` is a thin launcher around one more page of the local dashboard. It makes sure the
dashboard is being served (the guard's own, or it serves one itself like `paddock ui`), then starts a
Chromium-family browser in `--app` mode with a dedicated `--user-data-dir` (`~/.paddock/widget-profile`), so
the user's own browser profile is never touched. A second launch notices the profile's `SingletonLock`
(Linux/macOS) or the window titled "Paddock" (Windows) and does nothing, or focuses it, instead of opening a
duplicate. Preference order: Edge, Chrome, Brave on Windows; Chrome, Brave, Edge, Chromium on macOS;
whatever is on PATH on Linux; otherwise a small popup opened from `/widget/launch` in the default browser.

The page (`widget.html/js/css`, embedded) polls `GET /api/widget/status`, which returns the already-derived
mood (`dash.DeriveMood`: off beats a fresh catch beats an hour of alert after a real catch beats degraded
beats calm; a drill stamps CAUGHT for 20 seconds then settles to calm), the headline, the fact line and the
last catch. It also listens to `/api/stream` so a catch shows up at once. Same rules as the rest of the
dashboard: per-install token cookie, loopback Host only, strict CSP with no inline script or style, POSTs
need a same-origin Origin or the token header, and thief-controlled strings only ever reach the DOM through
`textContent`. `POST /api/widget/test` runs the fake thief inside the guard; `POST /api/widget/arm` pauses or
resumes recording (`daemon.Pipeline.SetPaused`; in memory, so a restart re-arms); `POST /api/widget/geometry`
remembers the window position in `widget.json`. Without a guard in the same process (a bare `paddock ui`)
Test and Disarm answer 501 and the buttons say so.

Windows extras use `user32` through `x/sys/windows` (no cgo): `SystemParametersInfo(SPI_GETWORKAREA)` for the
corner, `FindWindow` + `SetWindowPos(HWND_TOPMOST)` for always-on-top, and a second, non-elevated logon task
("Paddock Widget", `paddock widget --login-start`) that only shows the widget when `widget_at_login` is on.

## State

Everything lives under `config.Home()` (`~/.paddock`, overridable with `PADDOCK_HOME`): `manifest.json`,
`config.json` (holds the dashboard token), `catches.jsonl`, `sessions/`, `daemon.log`, `daemon.pid`,
`daemon.lock`, `fakeworld_host_key`, `widget.json` (window placement), `widget-profile/` (the widget window's own browser profile). Writes refuse symlinks; small files are replaced atomically.
`daemon.lock` (flock / LockFileEx), not the pid file, decides whether a guard is running.

## Design choices

- Create-only: Paddock never opens an existing user file for writing.
- Detection and attribution are separate, so a degraded watcher still reports "a decoy was read".
- One process, no IPC: the CLI reads the state files the daemon writes.

## Widget design

The desktop widget (`internal/dash/web/widget.{html,css,js}`, `widget/art.js`) is a quiet Apple-widget-style tile.
On Windows it lives in a borderless window Paddock owns (`internal/widget/host_windows.go`, WebView2): the page
draws the title strip and posts `drag`, `min`, `close`, `corner:xx`, `topmost:n`, `setup` and `open:/path` to the
host. Elsewhere, and as the fallback, it is a Chromium app window and those controls stay hidden.
Its design system (8pt grid, a four-step type scale, system fonts, one patina-blue accent, ember reserved for a real
catch, 1.5px line icons, one elevation) is written at the top of `widget.css`.

- **One illustration.** `widget/art.js` is a dependency-free canvas drawing of the paddock at night: three smooth
  ribbons of aurora (each drawn as thin upright strips, bright along its lower edge and fading up into rays) over
  two hills with a mist of light in the valley between them, a post-and-rail fence, and the horse standing in its
  paddock with a second horse further off. The horse is a clean silhouette made from the one-bit plates (nine of
  Muybridge's 132x49 gallop plates from `web/src/brand/horseFrames.ts`, plus a standing plate drawn for Paddock by
  `scripts/gen-stand-plate.py`), with the edge that faces the sky picked out in the aurora's colour. Moods are
  changes of that one picture, never new characters: calm is a warm amber-and-rose sky; alert (a real catch in
  the last hour) is the same sky gone hot red and brighter; a fresh catch flares it to that for about 1.4s;
  degraded is the sky in grey; off or paused is dim and still. There is a light-theme palette of the same scene.
  The canvas is capped at DPR 2, pauses when hidden or off-screen and is a single frame under
  `prefers-reduced-motion` or with Animation switched off in the widget's settings.
- **Motion is calm on purpose.** A widget sits in the corner of someone's eye all day, so nothing in it may jump
  or stream. The sky moves slowly and all of a piece (the ribbons sway and their folds brighten and fade; nothing
  slides past anything else) and the horse stands. It gallops only while something is happening (a test thief on
  the loose, a catch), at a real gallop's pace (12 plates a second) and in clean frames, never a cross-fade of two
  strides; standing is not a frame of the gallop, so it dissolves into the run and, after running on to the
  gathered frame, back out of it, once and quickly. Measured over three seconds at rest, the average change per
  frame across the lit picture is about 0.1 grey levels with no pixels jumping (the first, always-galloping
  version: 2.4, with 2.8% of pixels jumping every frame).
- **The numbers under the headline.** Decoys armed, catches today, and seven bars from `activity` in the status
  payload: how many times a decoy was read on each of the last seven local days (real catches, tests and quiet
  learning-mode reads alike), today last and lit.
- **First run is a state of the page.** A widget served by a process with no guard in it (`guard: false` in the
  status) shows the setup screen. `cmd/paddock/setup.go` plants the decoys, frees the port, asks for rights and
  lets the guard take over the same address; the page keeps polling and carries on. There are no dialog boxes.
- **Copy lives in the page.** The widget builds its headline and caption from the structured status fields
  (`mood`, `decoys`, `catches_today`, `last`), so wording can change without touching the Go payload. The server's
  `headline` and `fact` strings remain in the payload for other clients.
- **Security is unchanged.** Same endpoints, SSE with a 15s poll fallback, CSRF/Origin/token checks and strict CSP (no
  inline script or style, no external requests). Thief-controlled strings (process names, summaries) are only ever
  set through `textContent`.
