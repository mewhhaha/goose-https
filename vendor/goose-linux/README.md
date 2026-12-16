Private CI snapshot of [goose-linux](https://github.com/mewhhaha/goose-linux/tree/36c54c40228c656614462492bf73775fed3893cf/src/linux).
The workflow's read-only token cannot fetch another private repository.
Keep this checkout private. No cross-repo credentials are needed. Refresh
the six unchanged modules together from one reviewed revision, update
this pin and regenerate `sha256sum linux/*.goose > SHA256SUMS` here.
Do not maintain a fork. Run the DD tests in both profiles before updating.
The MIT notice covers wtime's embedded support.

The separate `runner/` snapshot pins [goose-linux L21](https://github.com/mewhhaha/goose-linux/tree/552e06143a08fbea444308939494802e718857a2)
for the P3 and DD queue tests only. Keep its `build.py` and all five files
under `support/` unchanged, with their own SHA256SUMS. The helper installs
L9, L13, L15 and L21 bindings into a disposable wtime tree. Only call
`install_runner_bindings`. The toolchain selection in that helper's CLI
is unused. Never install this linker system-wide or grant it to guests.
