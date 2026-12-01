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

## Cutting a release (v0.2.0 is next)

The website's download buttons and the install scripts fetch from the **latest release**, so a change
reaches people only when a release is cut. The `## [0.2.0]` heading in `CHANGELOG.md` is already dated.
Easiest, no git needed: on GitHub open **Actions, release, Run workflow**, pick branch `main`, leave version
`0.2.0`, and run. The workflow creates the `v0.2.0` tag and the release itself. Or from a terminal:

```sh
git checkout main && git pull
git tag -a v0.2.0 -m "Paddock 0.2.0"
git push origin v0.2.0
```

The workflow publishes release notes from the matching `CHANGELOG.md` section (it fails if there is none).
Assets: `Paddock-Setup-<ver>.exe`, `Paddock-Setup.exe`, `paddock_<ver>_{linux,darwin}_{amd64,arm64}.tar.gz`,
`paddock_<ver>_windows_{amd64,arm64}.zip` (each zip holds `paddock.exe` and the windowed `paddockw.exe`), the unversioned copies of each (`paddock_linux_amd64.tar.gz`,
`paddock_windows_amd64.zip`, ...), `sha256sums.txt` and `manifests/`. If a run fails, fix it, delete the
release and tag (`git push --delete origin v<ver>; git tag -d v<ver>`) and tag again.

Test the install scripts without GitHub: serve a directory laid out as `download/v<ver>/<files>` and set
`PADDOCK_BASE_URL=http://127.0.0.1:8000 PADDOCK_VERSION=<ver>` (both `install.sh` and `install.ps1`).

## Website (Vercel)

The site is plain static files in `site/`, built from `web/` with `cd web && npm run build:site` (the result in
`site/` is committed). `site/vercel.json` carries the security headers and says there is no build step.
One-time setup in Vercel:

1. Add New, Project, import `brandongraff-dev/Paddock`.
2. Root Directory: `site`. Framework Preset: Other. Leave the build and install commands empty.
3. Production Branch: `main`. Every push to `main` then deploys; other branches get preview URLs.
4. Domains: add `openpaddock.dev` last, after checking the preview, and follow the DNS records Vercel shows.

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
