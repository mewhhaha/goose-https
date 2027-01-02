CI snapshot of [goose-linux](https://github.com/mewhhaha/goose-linux/tree/c6348487bc70e2c8dc7ffdc90ca4d861c0dffa72/src/linux).
Keep this checkout clean. No cross-repo credentials are needed. Refresh
the nine unchanged modules together from one reviewed revision, update
this pin and regenerate `sha256sum linux/*.goose > SHA256SUMS` here.
Do not maintain a fork. Run the DD tests in both profiles before updating.
The MIT notice covers wtime's embedded support.

The separate `runner/` snapshot pins [goose-linux runner](https://github.com/mewhhaha/goose-linux/tree/a67e7d6ef7c5f2cfc6183556bf5ab8aacedcaac9)
for the P3, DD queue and server tests. Keep its `build.py` and all eleven files
under `support/` unchanged, with their own SHA256SUMS. The helper installs
L9, L13, L15 and L21 bindings into a disposable wtime tree. Use
`install_runner_bindings`, `private_constants` and `check_context_uses`
for the matching private ABI. The helper's CLI toolchain selection is
unused. Never install this linker system-wide or grant it to guests.
