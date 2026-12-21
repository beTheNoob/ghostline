#!/bin/sh
# Ghostline installer: downloads the release binary for this machine and runs
# `ghostline install`. Usage: curl -fsSL .../install.sh | sudo sh
# Options via env: GHOSTLINE_VERSION (default latest), GHOSTLINE_LEARN (default 24h).
set -eu
REPO="DhruvP2205/ghostline"
VERSION="${GHOSTLINE_VERSION:-latest}"
LEARN="${GHOSTLINE_LEARN:-24h}"

if [ "$(uname -s)" != "Linux" ]; then
  echo "ghostline only runs on Linux" >&2; exit 1
fi
if [ "$(id -u)" != "0" ]; then
  echo "run as root: curl -fsSL https://raw.githubusercontent.com/$REPO/main/install.sh | sudo sh" >&2; exit 1
fi
case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac

if [ "$VERSION" = "latest" ]; then
  URL="https://github.com/$REPO/releases/latest/download/ghostline-linux-$ARCH"
else
  URL="https://github.com/$REPO/releases/download/$VERSION/ghostline-linux-$ARCH"
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
echo "Downloading $URL"
if command -v curl >/dev/null 2>&1; then
  curl -fsSL -o "$TMP/ghostline" "$URL"
else
  wget -qO "$TMP/ghostline" "$URL"
fi
if command -v sha256sum >/dev/null 2>&1; then
  if curl -fsSL -o "$TMP/sum" "$URL.sha256" 2>/dev/null; then
    (cd "$TMP" && sed "s#  .*#  ghostline#" sum | sha256sum -c -) || { echo "checksum mismatch" >&2; exit 1; }
  fi
fi
chmod 0755 "$TMP/ghostline"
"$TMP/ghostline" install --learn "$LEARN"
