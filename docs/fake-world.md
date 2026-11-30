# The fake world (v2)

Breadcrumbs inside the decoys (`.env`, `deploy.sh`, AWS and kube configs) point at three listeners,
all on `127.0.0.1`:

| Service | Address | Notes |
| --- | --- | --- |
| SSH | `127.0.0.1:2222` | Any login works. Fake shell: `whoami`, `ls`, `cat .env`, `rm -rf /` (refused) |
| AWS-style HTTP | `127.0.0.1:4566` | LocalStack's port. e.g. STS `GetCallerIdentity` returns fake XML |
| Postgres | `127.0.0.1:15432` | Wire-protocol stub; covered by unit tests only, not yet probed live |

## Guarantees

- It never executes a command. Every reply is text.
- Thief input is hostile: variable expansion, environment, fake files and per-session bytes are all capped;
  at most 64 concurrent connections; 200 sessions are kept.
- Sessions are saved only once the thief sends something, and linked to a catch at their first frame.
- Replay and `.cast` export show control characters as text and drop bidi overrides.

## Improvisers

Default is **scripted**: deterministic, offline. Opt in to an LLM improviser with your own key (env var
name must match `*API_KEY*` or `*ANTHROPIC*`). Global limits: 20 calls/min, 20k tokens/hour, 100k/day,
with the scripted improviser taking over past the budget. Thief input is JSON-encoded in the prompt.

## Replay

```sh
paddock replay --fast <session-id>
paddock replay --cast out.cast <session-id>   # flags before the id
```

Known cosmetic quirk: an SSH replay can show "exitexit" at the end (typed text echoed, then printed again).
