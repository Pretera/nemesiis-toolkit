VERSION  ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT   ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE     ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS   = -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.buildDate=$(DATE)
BINARY    = nemesiis-toolkit

.PHONY: build test lint release-local clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) ./cmd/nemesiis-toolkit/

test:
	go test ./... -count=1 -race

lint:
	go vet ./...
	@if command -v gofmt >/dev/null; then \
		test -z "$$(gofmt -l .)" || (echo "gofmt check failed:" && gofmt -l . && exit 1); \
	fi

release-local: clean
	@mkdir -p dist
	@for pair in windows/amd64 windows/arm64 linux/amd64 linux/arm64 darwin/amd64 darwin/arm64; do \
		os=$${pair%%/*}; arch=$${pair##*/}; \
		ext=""; [ "$$os" = "windows" ] && ext=".exe"; \
		echo "Building $$os/$$arch..."; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch \
			go build -trimpath -ldflags "$(LDFLAGS)" \
			-o dist/$(BINARY)-$$os-$$arch$$ext ./cmd/nemesiis-toolkit/; \
	done
	@cd dist && shasum -a 256 * > checksums-sha256.txt
	@echo "Binaries in dist/"

clean:
	rm -rf dist $(BINARY)
