# Paddock - build, package, test.  `make help` for targets.
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo 0.2.0-dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT)
DIST    := dist
PKG     := ./cmd/paddock
TARGETS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64
GOEXE   := $(shell go env GOEXE)

.PHONY: help build build-all archives aliases checksums test vet fmt-check clean site run-test assets winres
help:
	@echo "build build-all archives checksums test vet fmt-check clean site run-test assets winres"

build:
	@mkdir -p $(DIST)
	CGO_ENABLED=0 go build -trimpath -ldflags '$(LDFLAGS)' -o $(DIST)/paddock$(GOEXE) $(PKG)

build-all:
	@mkdir -p $(DIST)
	@set -e; for t in $(TARGETS); do \
	  os=$${t%/*}; arch=$${t#*/}; ext=""; [ $$os = windows ] && ext=".exe"; \
	  out="$(DIST)/paddock_$(VERSION)_$${os}_$${arch}$$ext"; \
	  echo "building $$out"; \
	  GOOS=$$os GOARCH=$$arch CGO_ENABLED=0 go build -trimpath -ldflags '$(LDFLAGS)' -o "$$out" $(PKG); \
	  if [ $$os = windows ]; then \
	    outw="$(DIST)/paddockw_$(VERSION)_$${os}_$${arch}.exe"; \
	    echo "building $$outw (windowed: no console)"; \
	    GOOS=$$os GOARCH=$$arch CGO_ENABLED=0 go build -trimpath -ldflags '$(LDFLAGS) -H=windowsgui' -o "$$outw" $(PKG); \
	  fi; \
	done

# Each archive holds the binary (paddock / paddock.exe) plus README/LICENSE. Windows archives also
# carry paddockw.exe: the same program built for the Windows subsystem, so opening the widget from
# Explorer or a sign-in task never shows a console window.
archives: build-all
	@set -e; for t in $(TARGETS); do \
	  os=$${t%/*}; arch=$${t#*/}; ext=""; [ $$os = windows ] && ext=".exe"; \
	  bin="$(DIST)/paddock_$(VERSION)_$${os}_$${arch}$$ext"; \
	  name="paddock_$(VERSION)_$${os}_$${arch}"; \
	  stage="$(DIST)/stage/$$name"; rm -rf "$$stage"; mkdir -p "$$stage"; \
	  cp "$$bin" "$$stage/paddock$$ext"; cp LICENSE "$$stage/"; [ -f README.md ] && cp README.md "$$stage/" || true; \
	  if [ $$os = windows ]; then cp "$(DIST)/paddockw_$(VERSION)_$${os}_$${arch}.exe" "$$stage/paddockw.exe"; fi; \
	  if [ $$os = windows ]; then (cd $(DIST)/stage && zip -qr "../$$name.zip" "$$name"); \
	  else tar -C $(DIST)/stage -czf "$(DIST)/$$name.tar.gz" "$$name"; fi; \
	done
	@rm -rf $(DIST)/stage

checksums:
	@cd $(DIST) && files=$$(ls paddock_* Paddock-Setup* 2>/dev/null | sort -u) && \
	{ if command -v sha256sum >/dev/null 2>&1; then sha256sum $$files; else shasum -a 256 $$files; fi; } > sha256sums.txt
	@cat $(DIST)/sha256sums.txt

test:
	go test ./...

vet:
	go vet ./...

fmt-check:
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

clean:
	rm -rf $(DIST)

# The Paddock mark as Windows assets (icon, installer art), drawn from the same pixels as the favicon.
assets:
	go run scripts/gen-assets.go

# Optional: give paddock.exe itself the icon and version details (what Explorer shows for the bare
# file). Writes cmd/paddock/rsrc_windows_*.syso, which Go links automatically. Not run by the release
# workflow; the installer's shortcuts, the widget window and the tray already carry the icon.
winres:
	cd cmd/paddock && go run github.com/tc-hib/go-winres@v0.3.3 make --in winres/winres.json --arch amd64,arm64

# The site serves the installers at /install.sh and /install.ps1: keep its copies in sync.
site:
	cp scripts/install.sh scripts/install.ps1 site/

# Stable, unversioned names for the website's "latest" download links
# (GitHub's releases/latest/download/<name> needs an exact asset name).
aliases:
	@set -e; cd $(DIST); for f in paddock_*_*_*.tar.gz paddock_*_*_*.zip; do \
	  [ -f "$$f" ] || continue; a=$$(echo "$$f" | sed -E 's/^paddock_[^_]+_/paddock_/'); cp "$$f" "$$a"; done; \
	for f in Paddock-Setup-*.exe; do [ -f "$$f" ] && cp "$$f" Paddock-Setup.exe || true; done

# Build, then run the self-test against a throwaway home so nothing real is touched.
run-test: build
	@tmp=$$(mktemp -d); \
	echo "using temporary home $$tmp"; \
	PADDOCK_HOME="$$tmp/home" PADDOCK_USERHOME="$$tmp/user" $(DIST)/paddock$(GOEXE) test; rc=$$?; \
	rm -rf "$$tmp"; exit $$rc
