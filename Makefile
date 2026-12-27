BINARY_NAME := herald
SRC_DIR := src
BUILD_DIR := ./cmd/herald
GO := go
LDFLAGS := -s -w
VERSION := $(shell [ -n "$$HERALD_VERSION" ] && echo "$$HERALD_VERSION" || (git describe --tags --exact-match 2>/dev/null || git describe --always --dirty || echo "dev"))
GIT_COMMIT ?= $(shell if [ -n "$$HERALD_COMMIT" ]; then echo "$$HERALD_COMMIT"; else git rev-parse --short HEAD 2>/dev/null; fi)
# auto (default: infer from version) | edge | beta | stable
CHANNEL ?= auto
BUILD_TIME := $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
BUILD_FLAGS := -X main.Version=$(VERSION) -X main.buildChannel=$(CHANNEL) -X main.buildCommit=$(GIT_COMMIT) -X main.BuildTime=$(BUILD_TIME)

all: build

EDITION ?= supported

GO_TAGS :=
ifeq ($(EDITION),community)
GO_TAGS := community
endif

build:
	cd $(SRC_DIR) && CGO_ENABLED=0 $(GO) build -trimpath -mod=mod -tags "$(GO_TAGS)" -ldflags "$(BUILD_FLAGS)" -o ../$(BINARY_NAME) $(BUILD_DIR)

build-community:
	$(MAKE) build EDITION=community

build-supported:
	$(MAKE) build EDITION=supported

build-release:
	cd $(SRC_DIR) && CGO_ENABLED=0 $(GO) build -trimpath -mod=mod -tags "$(GO_TAGS)" -ldflags "$(LDFLAGS) $(BUILD_FLAGS)" -o ../$(BINARY_NAME) $(BUILD_DIR)

build-all:
	cd $(SRC_DIR) && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -trimpath -mod=mod -ldflags "$(LDFLAGS) $(BUILD_FLAGS)" -o ../$(BINARY_NAME)_x86_64 $(BUILD_DIR)
	cd $(SRC_DIR) && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build -trimpath -mod=mod -ldflags "$(LDFLAGS) $(BUILD_FLAGS)" -o ../$(BINARY_NAME)_aarch64 $(BUILD_DIR)
	cd $(SRC_DIR) && CGO_ENABLED=0 GOOS=openbsd GOARCH=amd64 $(GO) build -trimpath -mod=mod -ldflags "$(LDFLAGS) $(BUILD_FLAGS)" -o ../$(BINARY_NAME)_openbsd_amd64 $(BUILD_DIR)
	cd $(SRC_DIR) && CGO_ENABLED=0 GOOS=openbsd GOARCH=arm64 $(GO) build -trimpath -mod=mod -ldflags "$(LDFLAGS) $(BUILD_FLAGS)" -o ../$(BINARY_NAME)_openbsd_arm64 $(BUILD_DIR)

clean:
	rm -f $(BINARY_NAME) $(BINARY_NAME)_x86_64 $(BINARY_NAME)_aarch64 $(BINARY_NAME)_openbsd_amd64 $(BINARY_NAME)_openbsd_arm64

HERALD_TEST_DIR ?= ../herald-test

test:
	@if [ -d $(HERALD_TEST_DIR)/unit-tests ]; then \
		rsync -a --include='*/' --include='*_test.go' --exclude='*' \
			$(HERALD_TEST_DIR)/unit-tests/ src/; \
	fi
	cd $(SRC_DIR) && CGO_ENABLED=0 $(GO) test -count=1 -short ./...
	@find src -name "*_test.go" -delete 2>/dev/null || true

test-all: test

test-integration:
	@if [ -x $(HERALD_TEST_DIR)/matrix/run-all.sh ]; then \
		$(HERALD_TEST_DIR)/matrix/run-all.sh; \
	else \
		echo "no herald-test repo (expected at $(HERALD_TEST_DIR))"; \
		exit 2; \
	fi

clean-vendor:
	rm -rf vendor

install:
	mkdir -p /usr/local/bin
	cp $(BINARY_NAME) /usr/local/bin/$(BINARY_NAME)

release: clean build-all
	@echo "Binaries built with version: $(VERSION) and ready for release: $(BINARY_NAME)_x86_64, $(BINARY_NAME)_aarch64"

check-release:
	@if git describe --tags --exact-match >/dev/null 2>&1; then \
		if git diff-index --quiet HEAD --; then \
			GIT_TAG=$$(git describe --tags --exact-match); \
			if grep -q "version = \"$$GIT_TAG\"" flake.nix; then \
				echo "Repository is clean and tagged. Tag $$GIT_TAG matches version in flake.nix. Ready for release."; \
			else \
				FLAKE_VERSION=$$(grep -o 'version = "[^"]*"' flake.nix | cut -d'"' -f2); \
				echo "Error: Git tag ($$GIT_TAG) does not match version in flake.nix ($$FLAKE_VERSION)"; \
				exit 1; \
			fi; \
		else \
			echo "Repository is tagged but has uncommitted changes. Please commit or stash changes before release."; \
			exit 1; \
		fi; \
	else \
		echo "Repository is not tagged. Please create a tag before release."; \
		exit 1; \
	fi

container-build:
	docker build --build-arg HERALD_VERSION=$(VERSION) --build-context src=. -t nfrastack/$(BINARY_NAME):$(VERSION) -f container/Containerfile container
	docker tag nfrastack/$(BINARY_NAME):$(VERSION) nfrastack/$(BINARY_NAME):latest

version:
	@if [ -n "$(V)" ]; then \
		sed -i 's/^\(      version = "\)[^"]*"/\1$(V)"/' flake.nix; \
		echo "version set to $(V): flake.nix"; \
	else \
		echo "flake.nix:  $$(grep -o 'version = "[^"$$][^"]*"' flake.nix | head -1 | cut -d'"' -f2)"; \
		echo "git:        $$(git describe --tags --exact-match 2>/dev/null || git describe --always --dirty 2>/dev/null || echo dev)"; \
	fi

# Verify every Go version pin agrees and the flake hash matches the real
# tarball. Fails loudly instead of leaving direnv broken.
go-version-check:
	@want="$(V)"; \
	if [ -z "$$want" ]; then want=$$(grep -o '^go [0-9.]*' $(SRC_DIR)/go.mod | awk '{print $$2}'); fi; \
	[ -n "$$want" ] || { echo "error: cannot determine wanted Go version (set V=x.y.z or fix $(SRC_DIR)/go.mod)"; exit 1; }; \
	fail=0; \
	got=$$(grep -o '^go [0-9.]*' $(SRC_DIR)/go.mod | awk '{print $$2}'); \
	[ "$$got" = "$$want" ] || { echo "mismatch: $(SRC_DIR)/go.mod go=$$got, want $$want"; fail=1; }; \
	got=$$(grep -o 'goVersion = "[^"]*"' flake.nix | cut -d'"' -f2); \
	[ "$$got" = "$$want" ] || { echo "mismatch: flake.nix goVersion=$$got, want $$want"; fail=1; }; \
	for f in .github/workflows/branch-build.yml .github/workflows/release.yml; do \
		[ -f "$$f" ] || continue; \
		got=$$(grep -o "GO_VERSION: '[^']*'" "$$f" | head -1 | cut -d"'" -f2); \
		[ -z "$$got" ] || [ "$$got" = "$$want" ] || { echo "mismatch: $$f GO_VERSION=$$got, want $$want"; fail=1; }; \
	done; \
	if [ -f container/Containerfile ]; then \
		got=$$(grep -o 'GOLANG_VERSION="[^"]*"' container/Containerfile | cut -d'"' -f2); \
		[ "$$got" = "$$want" ] || { echo "mismatch: container/Containerfile GOLANG_VERSION=$$got, want $$want"; fail=1; }; \
	fi; \
	if [ "$$fail" != "0" ]; then echo "error: Go version pins disagree - run 'make go-version V=<x.y.z>'"; exit 1; fi; \
	echo "pins agree on $$want - verifying hash against go.dev..."; \
	have=$$(grep -o 'goOverrideHash = "[^"]*"' flake.nix | cut -d'"' -f2); \
	case "$$have" in "sha256-"*) :;; *) echo "mismatch: flake.nix goOverrideHash missing or malformed"; exit 1;; esac; \
	want_hash=$$(nix store prefetch-file --json "https://go.dev/dl/go$$want.src.tar.gz" 2>/dev/null | grep -o '"hash": *"[^"]*"' | cut -d'"' -f4); \
	[ -n "$$want_hash" ] || { echo "error: could not prefetch go$$want tarball to verify hash (network?)"; exit 1; }; \
	if [ "$$have" != "$$want_hash" ]; then echo "mismatch: flake.nix goOverrideHash does not match go.dev tarball for $$want"; echo "  flake: $$have"; echo "  go.dev: $$want_hash"; exit 1; fi; \
	echo "go $$want verified: pins agree, hash matches go.dev"
	
go-version:
	@if [ -n "$(V)" ]; then \
		echo "$(V)" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+$$' || { echo "error: V must be full X.Y.Z (got '$(V)')"; exit 1; }; \
		MAJMIN=$$(echo "$(V)" | cut -d. -f1,2); \
		sed -i 's/\(goVersion = "\)[^"]*"/\1$(V)"/' flake.nix; \
		for f in .github/workflows/branch-build.yml .github/workflows/release.yml; do \
			[ -f "$$f" ] && sed -i "s/GO_VERSION: '[^']*'/GO_VERSION: '$(V)'/" "$$f"; \
		done; \
		[ -f container/Containerfile ] && sed -i 's/GOLANG_VERSION="[^"]*"/GOLANG_VERSION="$(V)"/' container/Containerfile; \
		if grep -q 'GoLang [0-9][0-9]*\.[0-9][0-9]*' README.md 2>/dev/null; then \
			sed -i "s/GoLang [0-9][0-9]*\.[0-9][0-9]*/GoLang $$MAJMIN/" README.md; \
		fi; \
		(cd $(SRC_DIR) && $(GO) mod edit -go=$(V)); \
		echo "go $(V): go.mod + flake + gha + container + README"; \
		HASH=$$(nix store prefetch-file --json "https://go.dev/dl/go$(V).src.tar.gz" 2>/dev/null | grep -o '"hash": *"[^"]*"' | cut -d'"' -f4); \
		if [ -z "$$HASH" ]; then \
			echo "error: auto-prefetch failed - refusing to leave flake.nix with a stale goOverrideHash (direnv would break). Fix network/access and re-run, or set it manually:"; \
			echo "  nix store prefetch-file --json https://go.dev/dl/go$(V).src.tar.gz"; \
			exit 1; \
		fi; \
			sed -i "s|goOverrideHash = \"[^\"]*\"|goOverrideHash = \"$$HASH\"|" flake.nix; \
			echo "goOverrideHash auto-set to $$HASH"; \
		$(MAKE) -f $(CURDIR)/Makefile --no-print-directory go-version-check V=$(V); \
	else \
		echo "go.mod:     $$(grep -o '^go [0-9.]*' $(SRC_DIR)/go.mod)"; \
		echo "flake:      $$(grep -o 'goVersion = "[^"]*"' flake.nix)"; \
		echo "gha branch: $$(grep -o "GO_VERSION: '[^']*'" .github/workflows/branch-build.yml)"; \
		echo "gha release:$$(grep -o "GO_VERSION: '[^']*'" .github/workflows/release.yml)"; \
		echo "container:  $$(grep -o 'GOLANG_VERSION="[^"]*"' container/Containerfile)"; \
		echo "readme:     $$(grep -o 'GoLang [0-9.]*' README.md | head -1)"; \
	fi

help:
	@echo "make build              Build the binary"
	@echo "make build-release      Build the binary with version information"
	@echo "make build-all          Build binaries for x86_64 and aarch64"
	@echo "make clean              Clean up build artifacts"
	@echo "make test               Run unit tests (private overlay from ../herald-test)"
	@echo "make test-all           Run unit tests"
	@echo "make test-integration   Run integration matrix (private overlay)"
	@echo "make install            Install the binary locally"
	@echo "make release            Build and prepare for release"
	@echo "make check-release      Verify if the repository is tagged and clean"
	@echo "make container-build    Build the Container image with HERALD_VERSION as build-arg and tag"
	@echo "make version [V=x]      Show app version, or set it (flake.nix)"
	@echo "make go-version [V=x]   Show Go version, or set it (go.mod + flake + gha + container + README)"
	@echo "make go-version-check [V=x] Verify Go pins agree"
	@echo "make help               Show this message"
