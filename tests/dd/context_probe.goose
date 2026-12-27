import std;
import os;

extern fn file_equal(data: const u8[:], fd: i64) -> i64 = "dd_file_equal";

fn main() {
    // stdin is the same regular file. pread does not move its file offset.
    for i in 2 {
        var data: u8[>..] = [];
        if !read_file("payload", data) || data.len != 131073 { exit(11); }
        if file_equal(data[..], 0) != 1 { exit(12); }
        if file_equal(data[..131072], 0) != 0 { exit(13); }
        data[65536] = data[65536] ^ 1;
        if file_equal(data[..], 0) != 0 { exit(14); }
    }
    write_stdout("ok\n");
}
