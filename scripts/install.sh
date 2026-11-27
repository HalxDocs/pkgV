#!/bin/sh
# Install pkgV from source (requires Go >= 1.26).
set -eu
REPO="${PKGV_REPO:-https://github.com/HalxDocs/pkgV.git}"
DIR="$(mktemp -d)"
trap 'rm -rf "$DIR"' EXIT
