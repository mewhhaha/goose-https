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
get_release goose-to-wasm v2026.6-40 goose-to-wasm-v2026.6-40-linux-x64.tar.gz \
    a403f6e2a02e4fdeb5cc3b96187b6ff8bf26b0457ecd24e3dfb529a75a01b5d0
get_release wtime v0.18.64 wtime-aot-v0.18.64-x86_64-unknown-linux-gnu.tar.gz \
    f6e4558d54bc3c5685dcefefd57b246b3f464a2d158b866e3129b80c4e23aa08
tar xzf goose-to-wasm-v2026.6-40-linux-x64.tar.gz
tar xzf wtime-aot-v0.18.64-x86_64-unknown-linux-gnu.tar.gz wtime-aot
