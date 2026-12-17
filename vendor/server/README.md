# Private server fixture pins

Private CI has no cross-repository credentials. Keep this repository
private. Copy only the listed files unchanged from these revisions.

- [goose-linux 1acbd1d](https://github.com/mewhhaha/goose-linux/tree/1acbd1db05886fb5d5b6b547ab566472a1eb4979)
  supplies the server, restore, TCP, native templates, disconnect and handoff fixtures.
- [goose-codecs a832c8e](https://github.com/mewhhaha/goose-codecs/tree/a832c8e352574f3d2418c3777bbad6c557450830)
  supplies the C42 pairing of the C41 stream selector and encoder workers.
- [goose-sqlite dbe93e5](https://github.com/mewhhaha/goose-sqlite/tree/dbe93e56f897e47c2c8084ce982a833032fb070b)
  supplies the read-only snapshot modules and reference version contract.

Use the adjacent goose-linux and goose-codecs snapshots for shared modules.
Regenerate this manifest with
`find linux codecs sqlite -type f | LC_ALL=C sort | xargs sha256sum > SHA256SUMS`
from a clean snapshot. Never include caches. The [D11 builder](../../tests/dd/server_build.py)
uses the shared stage in a temporary tree with local snapshot acquisition
and the project’s direct compiler pins. Keep new glue in the HTTPS project.

The Linux pin includes the 70e3f7c private image checks and the
c07e97c native driver. L33 provides the extra synchronous startup lane
for restored routes. Use [the private linker stage](../../tests/dd/native_guest.py)
for C41 with the same project tool digests. Its wtime b7bbde58 source
archive is pinned in `linux/integration/native_build.py`. Keep the native
resolver inside the disposable trusted test host.
