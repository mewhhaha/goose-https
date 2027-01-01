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
get_release goose-to-wasm v2026.6-37 goose-to-wasm-v2026.6-37-linux-x64.tar.gz \
    20c57ea9def5ac68da7521bdf53628f5366e8768d2f73b4cd551da5e12e79f41
get_release wtime v0.18.61 wtime-aot-v0.18.61-x86_64-unknown-linux-gnu.tar.gz \
    c4983f7d27e3e46e32c82a49d00dee771cc86b3a91c55205e881f4ebd6b85ae9
tar xzf goose-to-wasm-v2026.6-37-linux-x64.tar.gz
tar xzf wtime-aot-v0.18.61-x86_64-unknown-linux-gnu.tar.gz wtime-aot
