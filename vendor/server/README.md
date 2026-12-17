# Private server fixture pins

Private CI has no cross-repository credentials. Keep this repository
private. Copy only the listed files unchanged from these revisions.

- [goose-linux 0034a48](https://github.com/mewhhaha/goose-linux/tree/0034a48a38a653f3e5aa89b7732d74582fdec384)
  supplies the server, restore, TCP, native templates, disconnect and handoff fixtures.
- [goose-codecs e16704d](https://github.com/mewhhaha/goose-codecs/tree/e16704de9beca2198c86fecb5b546c8bca28f325)
  supplies the C41 stream selector and encoder workers.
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
