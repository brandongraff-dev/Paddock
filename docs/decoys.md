# Decoys

Each decoy is a **new standalone file** in the format a thief expects. Values are random per install and
valid nowhere. If the target path exists, Paddock picks a free name (`credentials.bak`, `config.bak`, ...).

| Kind | Default path | Content |
| --- | --- | --- |
| `ssh` | `~/.ssh/id_ed25519_backup` | A real ed25519 private key that is registered nowhere. Comment carries a per-install token |
| `aws` | `~/.aws/credentials` (else `credentials.bak`) | `AKIA` + 16 random chars, random secret, endpoint at the fake HTTP API |
| `kube` | `~/.kube/config` (else `config.bak`) | Fake cluster pointing at loopback, random token |
| `env` | `~/code/billing-service/.env` | Fake keys plus breadcrumbs (DB URL, API URL, SSH host) into the fake world |
| helper | `~/code/billing-service/deploy.sh` | A script referencing the decoy key; not watched, just bait for path-guessing |
| `wallet` | `~/.bitcoin/wallet.dat` | Berkeley-DB-looking header and noise; the folder must be empty or absent |
| `recovery` | `~/Documents/recovery-codes.txt` | Skipped if `~/Documents` is cloud-synced (OneDrive, iCloud) or a symlink |

## Rules

- Paddock only creates. It never edits or deletes anything it did not create.
- Every file is saved to `manifest.json` (path plus sha256) right after creation.
- `disarm` removes only regular files whose hash still matches. Edited decoys stay and are reported.
- Manifest paths must be absolute, clean and under the user's home, or Paddock refuses to use them.
- When run with `sudo`, created files are chowned to the home's owner.
