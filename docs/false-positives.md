# False positives

Decoys are files no legitimate tool opens, but a few well-meaning things scan home directories anyway:
search indexers, backup tools, sync clients, antivirus, `find`/`du` in a terminal.

## What Paddock does about it

- **Learning mode (24 h, hard-capped by the daemon).** Routine reads are logged quietly ("N reads logged
  quietly" on the dashboard). High-severity reads with a known process chain (for example, something
  launched by a package install) still alert.
- **Built-in ignores** for common sync, backup and antivirus processes. A built-in name only counts when
  the executable is in a trusted system path, so a renamed binary in a user directory is not ignored.
- **Self-reads.** `paddock status` and `doctor` open a short self-read window (capped at 10 s by file age).
- **Dedupe and caps.** Same process within 5 s collapses to one alert; 120 catches/min and 10 webhooks/min.

## What you can do

```sh
paddock status              # shows suggested processes after learning mode
paddock allow Spotlight     # trust a process by name (exact executable rules preferred)
paddock allow --list
paddock allow --remove Spotlight
```

`paddock allow` refuses shells and interpreters (`sh`, `python`, `node`, ...) without `--force`, since
allowing those would blind the guard. Unnamed reads say why they are unnamed and are marked UNRATED.
