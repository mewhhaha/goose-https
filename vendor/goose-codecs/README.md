Private CI snapshot of [goose-codecs ccf9fe1](https://github.com/mewhhaha/goose-codecs/tree/ccf9fe18ac2a34d05473f50685d103af02aacfb9).
This repository's read-only CI token cannot fetch another private repository.
Keep the snapshot private. Never edit the implementation here.

Copy the modules listed in SHA256SUMS directly from `src/codecs`, including
the nested reader modules and embedded Brotli tables. Keep THIRD_PARTY.md
and licenses/ verbatim. The Zstandard reader shares code tables and XXH64
with its encoder. The stream module imports deflate. Keep HTTP policy in
`integrations/dd/content.goose`. Regenerate the manifest
with `sha256sum codecs/*.goose codecs/*/* > SHA256SUMS`
and check both direct DD profiles. Keep decoder fixes upstream.
