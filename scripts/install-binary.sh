#!/bin/sh
# Install a prebuilt pkgV binary from GitHub Releases — no Go, no git clone.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/HalxDocs/pkgV/main/scripts/install-binary.sh -o /tmp/install-pkgv.sh && sh /tmp/install-pkgv.sh
#   PKGV_VERSION=v1.0.1 sh install-binary.sh          # pin a version
#   PKGV_INSTALL_DIR=/usr/local/bin sh install-binary.sh
set -eu

REPO="${PKGV_REPO:-HalxDocs/pkgV}"
INSTALL_DIR="${PKGV_INSTALL_DIR:-$HOME/.local/bin}"
VERSION="${PKGV_VERSION:-}"

os="$(uname -s | tr '[:upper:]' '[:lower:]')"
arch="$(uname -m)"
case "$os" in
  linux)  os="linux" ;;
  darwin) os="darwin" ;;
  *) echo "unsupported OS: $os (download the Windows .exe asset from the releases page)" >&2; exit 1 ;;
esac
case "$arch" in
  x86_64|amd64) arch="amd64" ;;
  aarch64|arm64) arch="arm64" ;;
  *) echo "unsupported architecture: $arch" >&2; exit 1 ;;
esac

if [ -z "$VERSION" ]; then
  VERSION="$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" \
    | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -1)"
fi
[ -n "$VERSION" ] || { echo "could not determine latest release version" >&2; exit 1; }

asset="pkgv-${os}-${arch}"
url="https://github.com/$REPO/releases/download/$VERSION/$asset"
echo "installing pkgV $VERSION ($asset) -> $INSTALL_DIR/pkgv"
mkdir -p "$INSTALL_DIR"
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
curl -fsSL "$url" -o "$tmp"
chmod +x "$tmp"
mv "$tmp" "$INSTALL_DIR/pkgv"
trap - EXIT

echo "installed: $INSTALL_DIR/pkgv"
case ":$PATH:" in
  *":$INSTALL_DIR:"*) ;;
  *) echo "note: $INSTALL_DIR is not on your PATH — add it or run the binary by full path" ;;
esac
"$INSTALL_DIR/pkgv" version
