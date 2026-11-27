#!/bin/sh
# Install pkgV from source (requires Go >= 1.26).
set -eu
REPO="${PKGV_REPO:-https://github.com/HalxDocs/pkgV.git}"
DIR="$(mktemp -d)"
trap 'rm -rf "$DIR"' EXIT
git clone --depth 1 "$REPO" "$DIR/pkgv"
cd "$DIR/pkgv"
go build -trimpath -ldflags "-s -w -X github.com/HalxDocs/pkgV/internal/version.Version=dev" -o pkgv ./cmd/pkgv
echo "built: $DIR/pkgv/pkgv"
echo "install with: sudo install -m0755 pkgv /usr/local/bin/pkgv"
./pkgv version
