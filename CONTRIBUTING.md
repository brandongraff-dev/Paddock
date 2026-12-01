# Contributing to Paddock

Thanks for helping. Paddock is small on purpose; please keep it that way.

## Ground rules

- Go 1.24, standard library plus `golang.org/x/crypto` and `golang.org/x/sys` only. Do not add dependencies.
  The one exception is `github.com/wailsapp/go-webview2` (pure Go, MIT), which only the Windows widget
  window uses (`internal/widget/host_windows.go`); nothing else may import it.
- Respect the product rules in the README ("Safety rules"). A change that edits or deletes an existing user
  file, adds telemetry, or lets the fake world execute anything will not be merged.
- Honour `PADDOCK_HOME` and `PADDOCK_USERHOME` so tests never touch a real home directory.
- Use `filepath` for paths; use build tags or `_goos.go` suffixes for OS-specific code.
- Wording is factual ("read a decoy credential"). Horse puns are welcome in the banners, not in error messages that matter.

## Dev loop

```sh
gofmt -l .                # must print nothing
go vet ./...
go test ./... -count=1
GOOS=windows go vet ./... # also darwin, linux
make build-all            # six targets into dist/
make run-test             # build and run `paddock test` against a throwaway home
```

If you edit `scripts/install.sh` or `install.ps1`, run `make site` (CI checks the copies in `site/`).
The website source is `web/`; its build output lives in `site/`.

## Pull requests

Small, focused, with tests. Say which OSes you actually ran it on. Anything touching macOS or Windows
watchers: please say whether you tested on real hardware.
