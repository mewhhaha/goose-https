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
get_release goose-to-wasm v2026.6-5 goose-to-wasm-v2026.6-5-linux-x64.tar.gz \
    4d8151f5f1805ba30db8fc5c3e850682fce1956c69b409b75976eb49f25e5a71
get_release wtime v0.15.0 wtime-aot-v0.15.0-x86_64-unknown-linux-gnu.tar.gz \
    0ec7ba886a77eda9b63fe5234d31266fb504539a07a48f9455d504d1df58d38e
tar xzf goose-to-wasm-v2026.6-5-linux-x64.tar.gz
tar xzf wtime-aot-v0.15.0-x86_64-unknown-linux-gnu.tar.gz wtime-aot
