# passwd.page — build + test targets
# Usage: make [target]. See `make help`.

BINARIES := passwd-server passwd passwd-mcp
FRONTEND_BUILD := frontend/build

GO ?= go
NPM ?= npm
VERSION ?= dev
VERSION_FLAGS := -ldflags "-X main.version=$(VERSION)"

# Ad-hoc codesign is required on Apple Silicon macOS to avoid SIGKILL on
# freshly-built CGO binaries. No-op on Linux.
UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Darwin)
  CODESIGN = codesign --force --sign - $(1)
else
  CODESIGN = true
endif

.PHONY: all help build frontend backend test test-go test-frontend \
        run clean install-deps e2e fmt vet $(BINARIES)

all: build

help:
	@echo "passwd.page build targets:"
	@echo "  make build          — frontend + all 3 Go binaries (codesigned on macOS)"
	@echo "  make frontend       — frontend only"
	@echo "  make backend        — Go binaries only (assumes frontend already built)"
	@echo "  make test           — go test + vitest"
	@echo "  make test-go        — go test ./..."
	@echo "  make test-frontend  — frontend vitest"
	@echo "  make e2e            — Playwright with isolated loopback servers"
	@echo "  make run            — build + run passwd-server on :8080"
	@echo "  make clean          — remove binaries and frontend build"
	@echo "  make install-deps   — install locked frontend and test dependencies"
	@echo "  make fmt            — gofmt"
	@echo "  make vet            — go vet"

build: backend

frontend: frontend/node_modules/.package-lock.json
	cd frontend && $(NPM) run build

frontend/node_modules/.package-lock.json: frontend/package-lock.json frontend/package.json
	cd frontend && $(NPM) ci

e2e/node_modules/.package-lock.json: e2e/package-lock.json e2e/package.json
	cd e2e && $(NPM) ci

backend: $(BINARIES)

passwd-server: frontend
	$(GO) build $(VERSION_FLAGS) -o $@ ./cmd/passwd-server
	@$(call CODESIGN,$@)

passwd:
	$(GO) build $(VERSION_FLAGS) -o $@ ./cmd/passwd
	@$(call CODESIGN,$@)

passwd-mcp:
	$(GO) build $(VERSION_FLAGS) -o $@ ./cmd/passwd-mcp
	@$(call CODESIGN,$@)

test: test-go test-frontend

test-go: frontend
	$(GO) test ./...

test-frontend: frontend
	cd frontend && ./node_modules/.bin/tsc --noEmit && ./node_modules/.bin/vitest run

e2e: build e2e/node_modules/.package-lock.json
	cd e2e && ./node_modules/.bin/playwright test

run: build
	./passwd-server -port 8080 -db passwd.db

install-deps:
	cd frontend && $(NPM) ci
	cd e2e && $(NPM) ci

fmt:
	$(GO) fmt ./...

vet:
	$(GO) vet ./...

clean:
	rm -f $(BINARIES)
	rm -rf $(FRONTEND_BUILD) frontend/.svelte-kit
