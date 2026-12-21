CI snapshot of [goose-codecs 8fd17bb](https://github.com/mewhhaha/goose-codecs/tree/8fd17bbae1cb494f6b2a3a8b0a64b8ec36f9b066).
Never edit the implementation here.

Copy the modules listed in SHA256SUMS directly from `src/codecs`, including
the nested reader modules and embedded Brotli tables. Keep THIRD_PARTY.md
and licenses/ verbatim. The Zstandard reader shares code tables and XXH64
with its encoder. The stream module imports deflate. Keep HTTP policy in
`integrations/dd/content.goose`. Regenerate the manifest
with `sha256sum codecs/*.goose codecs/*/* > SHA256SUMS`
and check both direct DD profiles. Keep decoder fixes upstream.
