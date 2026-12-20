Private CI snapshot of [goose-codecs 9c847d8](https://github.com/mewhhaha/goose-codecs/tree/9c847d8cbded0348c9457b128828a44eaec7fe3f).
This repository's read-only CI token cannot fetch another private repository.
Keep the snapshot private. Never edit the implementation here.

Copy the modules listed in SHA256SUMS directly from `src/codecs`, including
the nested reader modules and embedded Brotli tables. Keep THIRD_PARTY.md
and licenses/ verbatim. The Zstandard reader shares code tables and XXH64
with its encoder. The stream module imports deflate. Keep HTTP policy in
`integrations/dd/content.goose`. Regenerate the manifest
with `sha256sum codecs/*.goose codecs/*/* > SHA256SUMS`
and check both direct DD profiles. Keep decoder fixes upstream.
