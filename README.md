# Paddock

**Paddock plants fake credentials on your machine and names whatever touches them.**

<p>
  <img src="docs/img/widget-calm.png" alt="The Paddock widget: a horse in its paddock under an aurora, All quiet" width="230">
  <img src="docs/img/widget-caught.png" alt="The widget after a catch, showing which program read the decoy" width="230">
  <img src="docs/img/widget-setup.png" alt="The first-run screen: what Paddock does and one Set up button" width="230">
</p>

A fake SSH key. A fake AWS file. A fake `.env`. A fake wallet. No real tool ever opens those files, so
when something does (a poisoned npm or pip package, a rogue AI agent, plain old malware), Paddock tells
you **which program read it and what launched it**.

Free. Open source (Apache-2.0). No telemetry. Nothing leaves your machine. Site: <https://openpaddock.dev>

## Install

### Windows

1. Download `Paddock-Setup.exe` from the [latest release](https://github.com/brandongraff-dev/Paddock/releases/latest) and run it.
2. Say **Yes** to the Windows permission prompt. It is the only one.
3. Click through Setup. The Paddock widget appears in the corner of your screen and in the tray.

That is the whole install. Setup plants the decoys, starts the guard and releases a harmless test thief,
so the first thing you see is a real catch.

### macOS and Linux

```sh
curl -fsSL https://openpaddock.dev/install.sh | sh
```

```sh
paddock arm
```

```sh
paddock widget
```

`paddock arm` plants the decoys and starts the guard (it asks for your password once).
`paddock widget` opens the widget; it needs Chrome, Chromium, Brave or Edge installed.

Just curious? `paddock demo` runs a 20-second tour in a throwaway sandbox and touches nothing real.

## What you will see on Windows, and why

Paddock is a small, new, security-shaped program, so Windows is careful with it. Nothing below is a
sign that something went wrong.

| You see | Why | What to do |
| --- | --- | --- |
| "Windows protected your PC" (SmartScreen) | The installer is not code-signed yet | **More info**, then **Run anyway** |
| A permission prompt (UAC) for Paddock Setup | Windows only tells an administrator which program opened a file. That is how Paddock names the thief | **Yes** |
| The Paddock widget | You are guarded | Nothing. Close it whenever; it waits in the tray |

There is no second permission prompt, no licence page, no console window and no pop-up dialogs.
If you use the portable `paddock.exe` instead of Setup, the widget opens first, explains what Paddock
does and asks for permission when you press **Set up Paddock**.

## The widget

- **The picture** is the paddock at night: the horse standing by its fence under ribbons of aurora. A
  warm amber sky is quiet. A hot red, brighter sky means something took the bait. Grey means limited,
  dim means paused.
- **It stays calm.** The sky drifts slowly and the horse stands. It only gallops for a moment when a
  test runs or a catch lands. Settings has an Animation switch if you want it completely still.
- **The line under the headline** is how many decoys are armed, how many catches today, and seven
  small bars: how often a decoy was read on each of the last seven days (today is the lit one).
- **The card** under the headline is the last catch: the program that read the decoy and the chain of
  programs that launched it. Click it for details, a shareable image, or an evidence file.
- **Run a test** releases a harmless fake thief so you can watch a catch happen.
- **Pause** stops watching without removing the decoys.
- **Settings** (the gear) has protection status, recent catches, notifications, appearance, animation,
  which corner the widget sits in, keep on top, and open at sign-in.

On Windows the widget is its own borderless window: drag it by the top strip, minimise it, or close it
to the tray. Paddock keeps guarding either way.

### If it says "Limited"

Limited means Paddock can see that a decoy was read but cannot name the program, because the guard is
running without administrator rights. Press **Turn on full protection** in the widget (or **Fix** in
Settings) and approve the one prompt. From a terminal, `paddock arm` does the same.

## What Paddock changes on your machine

| What | Where | Removed by |
| --- | --- | --- |
| Six or seven decoy files | New files under your home folder, listed below | `paddock disarm` or uninstalling |
| Its own settings and catch log | `~/.paddock` | `paddock disarm --purge` |
| A background guard | A scheduled task (Windows), launchd daemon (macOS) or systemd service (Linux) | `paddock disarm` or uninstalling |
| File-read auditing for the decoys (Windows) | An audit entry on each decoy, and the "File System" audit policy | The entries are removed on disarm. The policy stays on, because Paddock cannot know whether it was on before |

Paddock **never edits or deletes a file that was already there**. If a path is taken it picks another name.

## What a catch looks like

From the terminal, `paddock test` prints the same catch the widget shows:

```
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
4. **Catch.** The widget shows it, a notification is sent, and the catch is appended to a hash-chained log.
5. **Play.** The decoys' breadcrumbs (hosts and URLs inside the fake files) point at a fake SSH server,
   fake cloud API and fake Postgres on `127.0.0.1`. The thief goes in; Paddock records everything and
   never runs a single command.

It is a tripwire, not a fortress, and not antivirus: it does not block anything. It tells you that
something went looking for credentials, and what.

## The decoys

| Decoy | Path | Notes |
| --- | --- | --- |
| SSH key | `~/.ssh/id_ed25519_backup` | Valid format, random key, never authorises anything |
| AWS credentials | `~/.aws/credentials` (or `.bak`) | Random `AKIA...` pair, points at the fake API |
| Kubeconfig | `~/.kube/config` (or `.bak`) | Fake cluster and token |
| `.env` + `deploy.sh` | `~/code/billing-service/` | Breadcrumbs to the fake DB, API and SSH host |
| Wallet | `~/.bitcoin/wallet.dat` | Looks like a wallet, holds nothing |
| Recovery codes | `~/Documents/recovery-codes.txt` | Skipped if Documents is cloud-synced |

Every value is random per install, in the right format, and valid nowhere. More in [docs/decoys.md](docs/decoys.md).

## FAQ

**Will it cry wolf?** It starts in a 24-hour *learning mode*: routine reads (indexers, backup tools) are
logged quietly, while high-severity reads still alert. `paddock allow <process>` trusts a process.
See [docs/false-positives.md](docs/false-positives.md).

**Why does it need administrator rights?** For one thing: operating systems only tell a privileged
watcher *which program* opened a file. Without those rights Paddock still notices the read ("Limited").
Details per OS: [docs/platforms.md](docs/platforms.md).

**Privacy?** No telemetry, no accounts, no network calls home. The widget's page is served on
`127.0.0.1` behind a per-install token. Cards and exports redact username, home path and hostname by default.

**How do I remove it?** Uninstall it from Windows Settings, or run `paddock disarm`. Both remove every
planted file and the guard. A decoy you have since edited is left in place and reported.

**What is the fake world?** Three loopback-only listeners (SSH on `2222`, an AWS-style API on `4566`,
Postgres on `15432`) that answer a thief with believable text and never execute anything. Replay a
recorded session with `paddock replay <id>`. See [docs/fake-world.md](docs/fake-world.md).

## Commands

Everything the widget does is also a command.

| Command | What it does |
| --- | --- |
| `paddock arm` | Plant decoys and start guarding |
| `paddock status` | What is armed, who is watching, what was caught |
| `paddock test` | Run a harmless fake thief and watch it get caught |
| `paddock widget` | Open the widget (`--corner br\|bl\|tr\|tl`, `--no-topmost`, `--at-login on\|off`, `--browser`) |
| `paddock ui` | Open the advanced dashboard in your browser (webhook, trusted programs, session replays) |
| `paddock allow <process>` | Stop alerting on a process you trust (`--list`, `--remove`) |
| `paddock card [id]` | Make a shareable CAUGHT card |
| `paddock export <id>` | Evidence bundle for one catch (JSON, redacted by default) |
| `paddock replay <id>` | Replay a recorded fake-world session (`--cast`, `--fast`) |
| `paddock demo` | A 20-second tour in a throwaway sandbox |
| `paddock doctor` | Check this machine can run Paddock well |
| `paddock disarm` | Remove every decoy and the guard (`--purge` also deletes catches and settings) |

## For contributors

```
cmd/paddock/        the CLI, the first-run flow and the Windows app entry point
internal/widget     the widget window (native WebView2 host on Windows, Chromium app window elsewhere)
internal/dash       the local API and the widget/dashboard pages (embedded)
internal/planter    create decoys, manifest, disarm
internal/watch      per-OS "who touched it?" backends
internal/attrib     process chain + severity
internal/daemon     the guard: pipeline, state, dashboard host
internal/fakeworld  fake SSH / HTTP / Postgres, session recorder
internal/card, notify, store, svc, sim, safefs, config, event, hidewin
web/                site source (built into site/)
packaging/          Homebrew, Scoop, winget, Inno Setup, systemd, launchd
docs/               architecture, platforms, releasing, ...
```

Issues and PRs welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md) and
[docs/architecture.md](docs/architecture.md). Security reports go through [SECURITY.md](SECURITY.md).
Be kind: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## License and lineage

Apache-2.0, see [LICENSE](LICENSE); third-party notices in [THIRD_PARTY.md](THIRD_PARTY.md).
This repository previously hosted a different, now-retired project (an attack-surface tool). The name
`Paddock` and this repo now belong to the tripwire tool described here.
