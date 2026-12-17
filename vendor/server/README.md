# Private server fixture pins

Private CI has no cross-repository credentials. Keep this repository
private. Copy only the listed files unchanged from these revisions.

- [goose-linux 71cf57c](https://github.com/mewhhaha/goose-linux/tree/71cf57cafe3c880fa482bc07c9d5cec27aa46b8d)
  supplies the L25/L26, L28, L30, L32 and L33 server, restore, TCP, Scriptw and handoff fixtures.
- [goose-codecs 50ee21b](https://github.com/mewhhaha/goose-codecs/tree/50ee21b7f90ef70e97012594b35a7430bcf8dab1)
  supplies the C37 stream selector and encoder workers.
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
for C37 with the same project tool digests. Its wtime b7bbde58 source
archive is pinned in `linux/integration/native_build.py`. Keep the native
resolver inside the disposable trusted test host.
