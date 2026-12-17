// Only the test build instruments persist(). The parent can cut power to
// this process at an observed boundary without relying on sleep timing.
fn checkpoint(phase: const u8[:]) {
    write_stdout(phase);
    flush_stdout();
    var token: u8[>..] = [];
    assert(read_stdin(token, 1) && token[..] == "+");
}
