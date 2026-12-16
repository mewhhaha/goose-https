    // Benchmark-only Linux TCP_NODELAY readback/set. No guest pointers.
    if op == 16 || op == 17 {
        if size != 0 || arg < 0 || arg > 1 { return -22; }
        var value: u32[1] = [arg as u32];
        if op == 17 { return sys_set_option(fd, 6, 1, value, 4); }
        var length: u32[1] = [4];
        let rc = sys_sock_error(fd, 6, 1, value, length);
        if rc < 0 { return rc; }
        if length[0] != 4 { return -22; }
        return value[0] as i64;
    }
