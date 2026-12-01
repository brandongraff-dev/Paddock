```
 .------.
 |  /\  |    ,~~.
 | /  \ |_.-' - \_        P A D D O C K
 | |  |  .  (  .--~~' >   plant bait. catch thieves. neigh.
 | |  |     \  \
 '------'    /\_/\_\
 all quiet in the paddock.
```

**Paddock plants fake credentials on your machine and names whatever touches them.**

A fake SSH key. A fake AWS file. A fake `.env`. A fake wallet. No real tool ever opens those files, so
when something does (a poisoned npm or pip package, a rogue AI agent, plain old malware), Paddock tells
you **which process read it and who launched it**. Then it lets the thief rob a make-believe localhost
world, records every keystroke, and lets you replay the heist.

Free. Open source (Apache-2.0). No telemetry. Nothing leaves your machine. Site: <https://openpaddock.dev>

## Why

Supply-chain attacks and sneaky agents all do the same thing first: go looking for credentials.
Antivirus tries to recognise the *attacker*. Paddock does the opposite: it sets out bait that is only
interesting to a thief, so a single read is a high-signal alarm, with the process chain attached.
It is a tripwire, not a fortress. It is small, honest about its limits, and kind of fun.

## 60-second quickstart

**Windows:** download `Paddock-Setup.exe` (or just `paddock.exe`) from the
[latest release](https://github.com/brandongraff-dev/Paddock/releases/latest) and double-click it.
Accept the UAC prompt once (that is what lets Paddock name the thief) and the app arms itself, runs a
harmless test thief, and then a **little widget** (about 340x460 px) appears in the bottom-right corner of
your screen: a pixel horse that is calm when the paddock is quiet and head-up when something bit, with
the last catch underneath and three buttons (Test it, Disarm, Full dashboard). Double-click again any
time to bring it back. The full dashboard is one click away.

**macOS / Linux:**

```sh
curl -fsSL https://openpaddock.dev/install.sh | sh
paddock arm      # plant the decoys, start guarding
paddock test     # release a harmless fake thief and watch it get caught
paddock widget   # a little always-handy window in the corner of your screen
paddock ui       # open the full local dashboard
```

Just curious? `paddock demo` runs a 20-second tour in a throwaway sandbox and touches nothing real.
Changed your mind? `paddock disarm` removes exactly what was planted.

## What a catch looks like

This is real output from `paddock test` (the process chain is shortened here; yours shows the full
parent chain):

```
Releasing a very suspicious package... it is sniffing around the stable...
definitely not stealing anything. just admiring the horses.
The thief has bolted. Check your catches.

 .------.
 |  /\  |    ,~~.
 | /  \ |_.-' O \_
 | |  |  .  (  .--~~' >
 | |  |     \  \
 '------'    /\_/\_\
 ==== CAUGHT (drill) ====
 decoy: ~/.ssh/id_ed25519_backup (ssh)
 time:  22:22:51 Mon 30 Nov 2026
 id:    c_0230af1d
 who:
   bash -c source ...
   `-> pdk test
     `-> pdk __paddock-sim ~/.ssh/id_...   <- read the decoy
 (drill: nothing real was touched)
```

`paddock card` turns a catch into a shareable image, with your username, home path and hostname
redacted by default.

## How it works

1. **Arm.** Paddock creates a handful of new decoy files and records every one in a manifest.
2. **Bite.** An OS-level watcher notices a read of a decoy (fanotify on Linux, `eslogger` on macOS,
   the Security audit log on Windows).
3. **Attribute.** It walks the process tree: who read it, who started them, who started *them*.
   Parentage decides severity (an `npm install` child is serious; a search indexer is not).
4. **Catch.** A card is printed, a notification is sent, and the catch is appended to a hash-chained log.
5. **Play.** The decoys' breadcrumbs (hosts and URLs inside the fake files) point at a fake SSH server,
   fake cloud API and fake Postgres on `127.0.0.1`. The thief goes in; Paddock records everything and
   never runs a single command.

## The decoys

| Decoy | Path | Notes |
| --- | --- | --- |
| SSH key | `~/.ssh/id_ed25519_backup` | Valid format, random key, never authorises anything |
| AWS credentials | `~/.aws/credentials` (or `.bak`) | Random `AKIA...` pair, points at the fake API |
| Kubeconfig | `~/.kube/config` (or `.bak`) | Fake cluster and token |
| `.env` + `deploy.sh` | `~/code/billing-service/` | Breadcrumbs to the fake DB, API and SSH host |
| Wallet | `~/.bitcoin/wallet.dat` | Looks like a wallet, holds nothing |
| Recovery codes | `~/Documents/recovery-codes.txt` | Skipped if Documents is cloud-synced |

If a file already exists at a path, Paddock picks a different name. It never edits or deletes yours.
More in [docs/decoys.md](docs/decoys.md).

## Rights needed, per OS

| OS | To *detect* a read | To *name the process* | What you get without it |
| --- | --- | --- | --- |
| Linux | any user (inotify) | root (fanotify) | "a decoy was read", no process |
| macOS | any user (poll) | root plus Full Disk Access (`eslogger`) | "a decoy was read", no process |
| Windows | any user (poll) | Administrator (audit log, event 4663) | "a decoy was read", no process |

Paddock asks for elevation once and says why. Details and caveats: [docs/platforms.md](docs/platforms.md).

## The fake world

On arm, Paddock opens three loopback-only listeners: an SSH server (`2222`), an AWS-ish HTTP API
(`4566`, LocalStack's port, so cloud CLIs "just work") and a Postgres (`15432`). They answer with
believable text, **never execute anything**, and treat every byte from the thief as hostile.
Sessions are recorded; replay one with `paddock replay <id>` or export an
[asciinema](https://asciinema.org) file with `paddock replay --cast out.cast <id>`.
The default improviser is scripted; you may opt in to an LLM with your own key.
See [docs/fake-world.md](docs/fake-world.md).

## FAQ

**Will it cry wolf?** It starts in a 24-hour *learning mode*: routine reads (indexers, backup tools) are
logged quietly, while high-severity reads still alert. `paddock allow <process>` trusts a process.
See [docs/false-positives.md](docs/false-positives.md).

**Is it antivirus?** No. It is not an EDR and does not block anything. It tells you something looked
for credentials, and who.

**Privacy?** No telemetry, no accounts, no network calls home. The dashboard binds `127.0.0.1` behind a
per-install token. Cards and exports redact username, home path and hostname by default.

**How do I remove it?** `paddock disarm` removes every planted file (listed in the manifest) and the
service. A decoy you have since edited is left in place and reported. `--purge` also deletes catches
and settings.

## Commands

| Command | What it does |
| --- | --- |
| `paddock arm` | Plant decoys and start guarding |
| `paddock status` | What is armed, who is watching, what was caught |
| `paddock test` | Run a harmless fake thief and watch it get caught |
| `paddock widget` | Open the little desktop widget (`--corner br\|bl\|tr\|tl`, `--no-topmost`, `--at-login on\|off`) |
| `paddock ui` | Open the full dashboard (`--widget` opens the widget instead) |
| `paddock allow <process>` | Stop alerting on a process you trust (`--list`, `--remove`) |
| `paddock card [id]` | Make a shareable CAUGHT card |
| `paddock export <id>` | Evidence bundle for one catch (JSON, redacted by default) |
| `paddock replay <id>` | Replay a recorded fake-world session (`--cast`, `--fast`) |
| `paddock demo` | A 20-second tour in a throwaway sandbox |
| `paddock doctor` | Check this machine can run Paddock well |
| `paddock disarm` | Remove every decoy and the service |

## Safety rules

- Decoys are **new standalone files**. Paddock never edits or deletes an existing file.
- Every file is listed in `manifest.json`; disarm removes exactly those (and only if unchanged).
- Every decoy value is random per install, in the right format, and valid nowhere.
- The fake world never runs commands; it only returns text. Thief input is hostile.
- The dashboard listens on `127.0.0.1` only, behind a token. No telemetry, ever.

## Project layout

```
cmd/paddock/        the CLI (and the Windows double-click app)
internal/planter    create decoys, manifest, disarm
internal/watch      per-OS "who touched it?" backends
internal/attrib     process chain + severity
internal/daemon     the guard: pipeline, state, dashboard host
internal/fakeworld  fake SSH / HTTP / Postgres, session recorder
internal/dash       dashboard (API + embedded UI)
internal/card, notify, store, svc, sim, safefs, config, event, hidewin
web/                site source (built into site/)
packaging/          Homebrew, Scoop, winget, Inno Setup, systemd, launchd
docs/               architecture, platforms, releasing, ...
```

## Contributing

Issues and PRs welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md). Security reports go through
[SECURITY.md](SECURITY.md). Be kind: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## License and lineage

Apache-2.0, see [LICENSE](LICENSE). This repository previously hosted a different, now-retired project
(an attack-surface tool). The name `Paddock` and this repo now belong to the tripwire tool described here.
