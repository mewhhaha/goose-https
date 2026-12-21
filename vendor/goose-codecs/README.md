CI snapshot of [goose-codecs e050cf1](https://github.com/mewhhaha/goose-codecs/tree/e050cf1b21bf45d662b710b7087d6dda0ec269f1).
Never edit the implementation here.

Copy the modules listed in SHA256SUMS directly from `src/codecs`, including
the nested reader modules and embedded Brotli tables. Keep THIRD_PARTY.md
and licenses/ verbatim. The Zstandard reader shares code tables and XXH64
with its encoder. The stream module imports deflate. Keep HTTP policy in
`integrations/dd/content.goose`. Regenerate the manifest
with `sha256sum codecs/*.goose codecs/*/* > SHA256SUMS`
and check both direct DD profiles. Keep decoder fixes upstream.
