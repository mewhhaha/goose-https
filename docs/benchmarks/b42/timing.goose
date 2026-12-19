import std;
import os;
import linux.file;

extern fn matches(data: const u8[:], fd: i64) -> i64 = "dd_file_equal";
fn main() {
    var dir = linux::Directory {};
    var file = linux::File {};
    assert(linux::directory("fixtures",dir)==0);
    assert(linux::open_readonly(dir,"bundle",file)==0);
    var a: u8[>..] = [];
    assert(read_file("fixtures/bundle",a));
    let fd = file.handle - 1;
    assert(matches(a[..],fd) == 1);
    var output: u8[>..] = [];
    for _i in 10 {
        let st = clock_ns();
        for j in 128 { assert(matches(a[..],fd)==1); }
        let done = clock_ns();
        output.clear();
        format(output,(done-st)/128,"\n");
        write_stdout(output[..]);
    }
    let stride: i64 = 4096;
    for page in 1+(a.len-1)/stride {
        for col in [0,1,7,8,15,16,23,24,31,32,39,40,47,48,55,56,63,64,2047,2048,4094,4095] {
            let pos = page*stride + col;
            if pos < a.len {
                a[pos] ^= 0x80;
                assert(matches(a[..],fd)==0);
                a[pos] ^= 0x80;
            }
        }
    }
    a[a.len-1] ^= 0x80;
    assert(matches(a[..],fd)==0);
    a[a.len-1] ^= 0x80;
    assert(matches(a[..],fd)==1);
    assert(matches(a[..a.len-1],fd)==0);
    a.push(0);
    assert(matches(a[..],fd)==0);
    assert(linux::close(file)==0 && linux::close(dir)==0);
}
