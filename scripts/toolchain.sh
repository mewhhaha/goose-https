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
get_release goose-to-wasm v2026.6-25 goose-to-wasm-v2026.6-25-linux-x64.tar.gz \
    ba5cd0b5590651c7c8708f4aad5e3de1ab466642d9e9b05a7cb65f87812c4d77
get_release wtime v0.18.52 wtime-aot-v0.18.52-x86_64-unknown-linux-gnu.tar.gz \
    6c2a5669b9160bdf1ce2d47b8738cf2a0e42525a3524289a272e729ba62fcd28
tar xzf goose-to-wasm-v2026.6-25-linux-x64.tar.gz
tar xzf wtime-aot-v0.18.52-x86_64-unknown-linux-gnu.tar.gz wtime-aot
