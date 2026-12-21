CI snapshot of [goose-linux](https://github.com/mewhhaha/goose-linux/tree/244fa6b085faec1cd4ac4d2317753c1d0474c93b/src/linux).
Keep this checkout clean. No cross-repo credentials are needed. Refresh
the nine unchanged modules together from one reviewed revision, update
this pin and regenerate `sha256sum linux/*.goose > SHA256SUMS` here.
Do not maintain a fork. Run the DD tests in both profiles before updating.
The MIT notice covers wtime's embedded support.

The separate `runner/` snapshot pins [goose-linux runner](https://github.com/mewhhaha/goose-linux/tree/244fa6b085faec1cd4ac4d2317753c1d0474c93b)
for the P3, DD queue and server tests. Keep its `build.py` and all eleven files
under `support/` unchanged, with their own SHA256SUMS. The helper installs
L9, L13, L15 and L21 bindings into a disposable wtime tree. Only call
`install_runner_bindings`. The toolchain selection in that helper's CLI
is unused. Never install this linker system-wide or grant it to guests.
