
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
        var rc: i64 = 0;
        loop {
            rc = read_page_words(fd,actual,n,offset);
            if rc != -4 { break; }
        }
        if rc < 0 { return rc; }
        if rc != n { return 0; }
        expected_words(src+offset,expected,n);
        // Any partial last word retains identical bytes from the
        // previously matched page, or the two zero initializers.
        if actual[..] != expected[..] { return 0; }
        offset += n;
    }
    var eof: i64 = 0;
    loop {
        eof = read_page_words(fd,actual,1,size);
        if eof != -4 { break; }
    }
    if eof < 0 { return eof; }
    return if eof == 0 { 1 } else { 0 };
}

export fn dd_gcm_init(kp: i64, kl: i64, rkp: i64, rkl: i64, hp: i64, hl: i64) -> i64 {
    return 0;
}

export fn dd_gcm_crypt(rkp: i64, rkl: i64, hp: i64, hl: i64, jp: i64, jl: i64, tp: i64, tl: i64, ap: i64, al: i64, dp: i64, dl: i64, flags: i64) -> i64 {
    return -1;
}

export fn dd_p256_mul(ap: i64, al: i64, bp: i64, bl: i64, op: i64, ol: i64) -> i64 {
    return 0;
}

export fn dd_p256_shamir(wp: i64, wl: i64, gp: i64, gl: i64, qp: i64, ql: i64, op: i64, ol: i64) -> i64 {
    return 0;
}

export fn dd_sha256_blocks(hp: i64, hl: i64, dp: i64, dl: i64, kp: i64, kl: i64) -> i64 {
    return 0;
}

export fn dd_sha512_blocks(hp: i64, hl: i64, dp: i64, dl: i64, kp: i64, kl: i64) -> i64 {
    return 0;
}

export fn dd_x25519(sp: i64, sl: i64, pp: i64, pl: i64, op: i64, ol: i64) -> i64 {
    return 0;
}

export fn dd_keccak_f1600(ap: i64, al: i64, rp: i64, rl: i64) -> i64 {
    return 0;
}

export fn dd_mlkem_op(op: i64, dp: i64, dl: i64, ap: i64, al: i64, bp: i64, bl: i64, tp: i64, tl: i64) -> i64 {
    return 0;
}

export fn dd_p256_scalars(sp: i64, sl: i64, ep: i64, el: i64, rp: i64, rl: i64, op: i64, ol: i64) -> i64 {
    return 0;
}
