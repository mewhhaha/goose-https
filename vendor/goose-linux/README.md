Private CI snapshot of [goose-linux](https://github.com/mewhhaha/goose-linux/tree/3d2a742e0afb2fb75d0a230410420bb6f2d08376/src/linux).
The workflow's read-only token cannot fetch another private repository.
Keep this checkout private. No cross-repo credentials are needed. Refresh
the six unchanged modules together from one reviewed revision, update
this pin and regenerate `sha256sum linux/*.goose > SHA256SUMS` here.
Do not maintain a fork. Run the DD tests in both profiles before updating.
The MIT notice covers wtime's embedded support.

The separate `runner/` snapshot pins [goose-linux L21](https://github.com/mewhhaha/goose-linux/tree/3d2a742e0afb2fb75d0a230410420bb6f2d08376)
for the P3, DD queue and server tests. Keep its `build.py` and all six files
under `support/` unchanged, with their own SHA256SUMS. The helper installs
L9, L13, L15 and L21 bindings into a disposable wtime tree. Only call
`install_runner_bindings`. The toolchain selection in that helper's CLI
is unused. Never install this linker system-wide or grant it to guests.
