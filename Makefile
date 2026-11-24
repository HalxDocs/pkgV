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

release:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/pkgv-linux-amd64 ./cmd/pkgv
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/pkgv-linux-arm64 ./cmd/pkgv
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/pkgv-darwin-amd64 ./cmd/pkgv
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/pkgv-darwin-arm64 ./cmd/pkgv
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/pkgv-windows-amd64.exe ./cmd/pkgv
