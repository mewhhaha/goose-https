#!/bin/sh
# Linux x86_64. Download into the ignored build tree. No global installation.
set -eu
cd "$(dirname "$0")/.."
test "$(uname -sm)" = "Linux x86_64"
mkdir -p build/tools
cd build/tools
get_release() {
    repo=$1
    tag=$2
    asset=$3
    checksum=$4
    if ! test -f "$asset"; then
        curl --fail --silent --show-error --retry 3 --location --proto '=https' \
          "https://github.com/mewhhaha/$repo/releases/download/$tag/$asset" -o "$asset.tmp"
        mv "$asset.tmp" "$asset"
    fi
    printf '%s  %s\n' "$checksum" "$asset" | sha256sum --check
}
get_release goose-to-wasm v2026.6-24 goose-to-wasm-v2026.6-24-linux-x64.tar.gz \
    f7b77b426273f05e1e5e1770f23d1cf6910ba47cdbbda015a4072328cbe762d3
get_release wtime v0.18.33 wtime-aot-v0.18.33-x86_64-unknown-linux-gnu.tar.gz \
    a1194c9dabdc6e6791ea20f54467d4c675a36ef5c734d099c8179a72f1e492fa
tar xzf goose-to-wasm-v2026.6-24-linux-x64.tar.gz
tar xzf wtime-aot-v0.18.33-x86_64-unknown-linux-gnu.tar.gz wtime-aot
