Private CI snapshot of [goose-codecs 056a416](https://github.com/mewhhaha/goose-codecs/tree/056a41653e488c33ee757451979fecb775c7cc93).
This repository's read-only CI token cannot fetch another private repository.
Keep the snapshot private. Never edit the implementation here.

Copy the modules listed in SHA256SUMS directly from `src/codecs`, including
the nested reader modules and embedded Brotli tables. Keep THIRD_PARTY.md
and licenses/ verbatim. The Zstandard reader shares code tables and XXH64
with its encoder. The stream module imports deflate. Copy the original
`integration/https_body.goose` to content.goose. Regenerate the manifest
with `sha256sum codecs/*.goose codecs/*/* content.goose > SHA256SUMS`
and check both direct DD profiles. Keep decoder fixes upstream.
