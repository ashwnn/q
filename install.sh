#!/usr/bin/env sh
# Puts the q binary in ./bin (prebuilt release if available, else built from source),
# then installs the optional external tools. No sudo. Safe to re-run.
#   ./install.sh            q + external tools
#   ./install.sh --q-only   q only
set -e
cd "$(dirname "$0")"
mkdir -p bin
REPO="${Q_REPO:-ashwnn/q}"

os=$(uname -s | tr '[:upper:]' '[:lower:]')
arch=$(uname -m)
case "$arch" in x86_64 | amd64) arch=x86_64 ;; arm64 | aarch64) arch=aarch64 ;; esac
asset="q-$os-$arch"

build() {
  command -v cargo >/dev/null 2>&1 || return 1
  echo "q: building from source" >&2
  cargo build --release --quiet && cp target/release/q bin/q
}

download() {
  tmp="bin/.q.download"
  rm -f "$tmp"
  if command -v gh >/dev/null 2>&1 && gh release download -R "$REPO" -p "$asset" -O "$tmp" 2>/dev/null; then
    :
  elif command -v curl >/dev/null 2>&1 && curl -fsSL ${GITHUB_TOKEN:+-H "Authorization: Bearer $GITHUB_TOKEN"} \
    -o "$tmp" "https://github.com/$REPO/releases/latest/download/$asset" 2>/dev/null; then
    :
  else
    rm -f "$tmp"
    return 1
  fi
  chmod +x "$tmp" && "$tmp" version >/dev/null 2>&1 && mv "$tmp" bin/q && echo "q: installed prebuilt $asset" >&2
}

# A checkout with a toolchain builds what is checked out; otherwise use the release binary.
if [ -n "$Q_PREBUILT" ]; then
  download || build
else
  build || download
fi || {
  echo "q: could not get a binary. Install Rust (https://rustup.rs) or publish a release for $asset." >&2
  exit 1
}

if [ "$1" != "--q-only" ] && [ -x scripts/install-tools.sh ]; then
  scripts/install-tools.sh
fi
