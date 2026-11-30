# Security policy

## Reporting a vulnerability

Please report privately via GitHub: **Security tab, "Report a vulnerability"** on
<https://github.com/brandongraff-dev/Paddock>. Do not open a public issue for something exploitable.
Include the OS, the Paddock version (`paddock version`), and steps to reproduce. We aim to reply within a
week. There is no bounty, but there is credit and gratitude.

## Threat model

Paddock defends against an unprivileged process running as you (a malicious dependency, an over-eager
agent, commodity malware) that goes looking for credential files. A read of a decoy is the signal.

In scope for bug reports:

- Paddock editing or deleting a file it did not create, or leaving files behind after `disarm`.
- Following symlinks, or privilege escalation through the daemon, installer or service files.
- The dashboard being reachable off-loopback or without its token.
- The fake world executing anything, or thief input escaping into logs, terminals or the UI.
- Decoys containing values that are valid anywhere, or leaking real user data into cards/exports.

## Non-goals

- Paddock is **not an EDR or antivirus**. It does not block, quarantine, or remove anything.
- A same-user attacker who knows Paddock is installed can read or tamper with `~/.paddock`; the hash chain
  makes tampering evident, not impossible. Naming the thief needs admin rights, and a thief with admin
  rights can simply stop the guard.
- The fake world is **local-only** (`127.0.0.1`). It is not a honeypot for the internet.
- Fast-exiting readers may be reported as unnamed; the card says so ("UNRATED").
