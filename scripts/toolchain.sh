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
get_release goose-to-wasm v2026.6-11 goose-to-wasm-v2026.6-11-linux-x64.tar.gz \
    03bb4290216171d92a93bb64f0231bc86b3941b0fdc831951495f32c4c0a9b20
get_release wtime v0.18.4 wtime-aot-v0.18.4-x86_64-unknown-linux-gnu.tar.gz \
    ba500fc871c266666832b08ac325ab6297c5c53a407a7fda4908eeb366d796ad
tar xzf goose-to-wasm-v2026.6-11-linux-x64.tar.gz
tar xzf wtime-aot-v0.18.4-x86_64-unknown-linux-gnu.tar.gz wtime-aot
