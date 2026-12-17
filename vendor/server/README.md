# Private server fixture pins

Private CI has no cross-repository credentials. Keep this repository
private. Copy only the listed files unchanged from these revisions.

- [goose-linux 3d2a742](https://github.com/mewhhaha/goose-linux/tree/3d2a742e0afb2fb75d0a230410420bb6f2d08376)
  supplies the L25/L26 server, restore, TCP, Scriptw and handoff fixtures.
- [goose-codecs 012edff](https://github.com/mewhhaha/goose-codecs/tree/012edfff58c2eda1e311004977ad879ee9cda534)
  supplies the C32 stream selector and encoder workers.
- [goose-sqlite dbe93e5](https://github.com/mewhhaha/goose-sqlite/tree/dbe93e56f897e47c2c8084ce982a833032fb070b)
  supplies the read-only snapshot modules and reference version contract.

Use the adjacent goose-linux and goose-codecs snapshots for shared modules.
Regenerate this manifest with
`find linux codecs sqlite -type f | LC_ALL=C sort | xargs sha256sum > SHA256SUMS`
from a clean snapshot. Never include caches. The [D11 builder](../../tests/dd/server_build.py)
uses the shared stage in a temporary tree with local snapshot acquisition
and the project’s direct compiler pins. Keep new glue in the HTTPS project.
