Private CI snapshot of [goose-linux](https://github.com/mewhhaha/goose-linux/tree/c6dd87ee3321ef336394c822d8c1c9c73c650111/src/linux).
The workflow's read-only token cannot fetch another private repository.
Keep this checkout private. No cross-repo credentials are needed. Refresh
the five unchanged modules together from one reviewed revision, update
this pin and regenerate `sha256sum linux/*.goose > SHA256SUMS` here.
Do not maintain a fork. Run the DD tests in both profiles before updating.
The MIT notice covers wtime's embedded support.

The separate `runner/` snapshot pins [goose-linux L13](https://github.com/mewhhaha/goose-linux/tree/989763c5912f06f557a22551efa16c4feb790877)
for the P3 extended-linker test only. Keep its `build.py` and both files
under `support/` unchanged, with their own SHA256SUMS. The helper installs
L9 and L13 bindings into a disposable wtime tree. Only call
`install_runner_bindings`. The toolchain selection in that helper's CLI
is unused. Never install this linker system-wide or grant it to guests.
