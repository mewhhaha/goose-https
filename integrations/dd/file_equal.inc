
// Verified DD runner only. These are the same memory64 argument slots
// as sys_pread and guest_copy. Keep both word arrays owned and aligned.
// Counts at both calls are bytes, checked against the fixed array extent.
extern fn read_page_words(fd: i64, data: u64[512]&, bytes: i64, offset: i64) -> i64 = "sys_pread";
extern fn expected_words(src: i64, data: u64[512]&, bytes: i64) = "guest_copy";

export fn dd_file_equal(src: i64, size: i64, fd: i64) -> i64 {
    if fd < 0 || fd > 2147483647 || size <= 0 || size > 1048576 { return -22; }
    guest_check(src,size);
    var actual: u64[512] = [0; 512];
    var expected: u64[512] = [0; 512];
    var offset: i64 = 0;
    while offset < size {
        let n = if size-offset < 4096 { size-offset } else { 4096 };
        let rc = read_page_words(fd,actual,n,offset);
        if rc < 0 { return rc; }
        if rc != n { return 0; }
        expected_words(src+offset,expected,n);
        // Any partial last word retains identical bytes from the
        // previously matched page, or the two zero initializers.
        if actual[..] != expected[..] { return 0; }
        offset += n;
    }
    let eof = read_page_words(fd,actual,1,size);
    if eof < 0 { return eof; }
    return if eof == 0 { 1 } else { 0 };
}
