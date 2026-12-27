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
get_release goose-to-wasm v2026.6-33 goose-to-wasm-v2026.6-33-linux-x64.tar.gz \
    8bcda537278794b9d133512889b7272eed0ae649f2f3053108d88e77cc606919
get_release wtime v0.18.58 wtime-aot-v0.18.58-x86_64-unknown-linux-gnu.tar.gz \
    71a7e16b3b56f48be626870247d0a4ecaf9cfe71d38976313beba6fc23e976ac
tar xzf goose-to-wasm-v2026.6-33-linux-x64.tar.gz
tar xzf wtime-aot-v0.18.58-x86_64-unknown-linux-gnu.tar.gz wtime-aot
