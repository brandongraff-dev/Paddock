## What and why

<!-- One or two sentences. Link the issue if there is one. -->

## Checklist

- [ ] `make fmt-check vet test` pass
- [ ] Decoys still only *create* new files (never edit or delete existing ones)
- [ ] `paddock disarm` still leaves the machine exactly as it was
- [ ] No telemetry, no new dependencies (stdlib + x/crypto + x/sys, plus go-webview2 for the Windows widget window only)
- [ ] Docs / help text updated if behaviour changed
