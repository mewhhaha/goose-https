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
get_release goose-to-wasm v2026.6-35 goose-to-wasm-v2026.6-35-linux-x64.tar.gz \
    3031d5fd6b13976c18bf4c27ea1fca973a9f5c173fd15617305a548939081695
get_release wtime v0.18.59 wtime-aot-v0.18.59-x86_64-unknown-linux-gnu.tar.gz \
    c3d6761af1bf893e35b3472561c90de052fa955bb7d544d31615cef5c7e2bdec
tar xzf goose-to-wasm-v2026.6-35-linux-x64.tar.gz
tar xzf wtime-aot-v0.18.59-x86_64-unknown-linux-gnu.tar.gz wtime-aot
