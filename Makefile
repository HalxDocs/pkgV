BINARY := pkgv
VERSION ?= dev
COMMIT  := $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE    := $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w -X github.com/HalxDocs/pkgV/internal/version.Version=$(VERSION) -X github.com/HalxDocs/pkgV/internal/version.Commit=$(COMMIT) -X github.com/HalxDocs/pkgV/internal/version.Date=$(DATE)

.PHONY: build test vet lint scan clean install release

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) ./cmd/pkgv

test:
	go test ./...

vet:
	go vet ./...

lint: vet
	gofmt -l cmd internal | grep . && exit 1 || true

scan: build
	./$(BINARY) scan --scanners repo --fail-on critical . || true

install: build
	install -m 0755 $(BINARY) /usr/local/bin/$(BINARY)

clean:
	rm -f $(BINARY) coverage.out

