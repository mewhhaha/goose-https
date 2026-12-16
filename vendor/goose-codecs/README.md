Private CI snapshot of [goose-codecs f0b0c9e](https://github.com/mewhhaha/goose-codecs/tree/f0b0c9e45027511687402357b010f24909a52c96).
This repository's read-only CI token cannot fetch another private repository.
Keep the snapshot private. Never edit the implementation here.

Copy `src/codecs/{decode,stream,inflate,support,deflate}.goose` verbatim
into `codecs/` and `integration/https_body.goose` verbatim to `content.goose`
from one reviewed commit. Update the revision, regenerate
`sha256sum codecs/*.goose content.goose > SHA256SUMS` in this directory and
require both direct DD builds. The stream constants module imports deflate.
Only the DD host compiles against these modules. Keep checksum fixes and
decoder development upstream.
