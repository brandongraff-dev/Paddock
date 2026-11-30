# Releasing

1. Update `CHANGELOG.md`. Tag `vX.Y.Z` and push the tag.
2. `.github/workflows/release.yml` runs tests, `make archives` (six targets), a Linux archive smoke test,
   builds `Paddock-Setup-<ver>.exe` with Inno Setup on Windows, runs `make aliases` (unversioned names the
   website links to: `Paddock-Setup.exe`, `paddock_<os>_<arch>.*`) and `make checksums`, then publishes
   `sha256sums.txt` with the release.
3. Update the Homebrew, Scoop and winget manifests (`scripts/render-manifests.sh`).
4. After editing `scripts/install.*`, run `make site` so `site/install.*` match (CI diffs them).

Local dry run: `make build-all checksums` produces `dist/paddock_<version>_<os>_<arch>[.exe]` plus
`dist/sha256sums.txt`. `dist/` is gitignored.

**Never verified:** the release workflow end to end (the `aliases` step in particular; if it fails every
site download link 404s), the Inno build, winget/scoop/brew manifests, `shellcheck` on `install.sh`.

## Open decision: macOS Endpoint Security

`eslogger` ships with macOS and needs no Apple entitlement, but requires root and Full Disk Access granted
by the user. A native Endpoint Security client would give a smoother install but requires the
`com.apple.developer.endpoint-security.client` entitlement (an Apple approval request), a Developer ID
certificate and notarisation. Not pursued yet.

## Open decision: Windows code signing

Binaries and the installer are **unsigned**, so SmartScreen will warn ("unknown publisher") until reputation
builds. Options: an OV/EV certificate, Azure Trusted Signing, or SignPath's free tier for open source.
Undecided; the release workflow has no signing step. Actions are pinned to major tags, not commit SHAs.
