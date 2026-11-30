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
| `internal/dash` | Dashboard API and embedded UI (loopback, token) |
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

## State

Everything lives under `config.Home()` (`~/.paddock`, overridable with `PADDOCK_HOME`): `manifest.json`,
`config.json` (holds the dashboard token), `catches.jsonl`, `sessions/`, `daemon.log`, `daemon.pid`,
`daemon.lock`, `fakeworld_host_key`. Writes refuse symlinks; small files are replaced atomically.
`daemon.lock` (flock / LockFileEx), not the pid file, decides whether a guard is running.

## Design choices

- Create-only: Paddock never opens an existing user file for writing.
- Detection and attribution are separate, so a degraded watcher still reports "a decoy was read".
- One process, no IPC: the CLI reads the state files the daemon writes.
