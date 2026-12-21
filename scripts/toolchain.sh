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
get_release goose-to-wasm v2026.6-13 goose-to-wasm-v2026.6-13-linux-x64.tar.gz \
    45a83e203fb17405bcb92fba7d3a70066d9185286fd5cd20a0077dd0d89ac7b2
get_release wtime v0.18.27 wtime-aot-v0.18.27-x86_64-unknown-linux-gnu.tar.gz \
    6337a7ea40b8da4477c5f42514715c0cfaba51b3f3486d19f4056c9f7c74bf9b
tar xzf goose-to-wasm-v2026.6-13-linux-x64.tar.gz
tar xzf wtime-aot-v0.18.27-x86_64-unknown-linux-gnu.tar.gz wtime-aot
