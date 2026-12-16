// Test-only process boundary for DD's queue, controller and worker roles.
// The host owns all eventfds. The worker observes, but never drains, a
// signal. Only the controller can clear it when assigning a vacant slot.
fn http_cancel_set(slot: i64, value: i64) {
    let fd = ddhost::cancel_fd(slot);
    if value == 0 { assert(linux::drain(fd) == 0); }
    else { assert(linux::notify(fd) == 0); }
}

fn queue_task(task: const Transfer&) -> bool {
    var frame: u8[>..] = [];
    binary::write_u32le(frame, task.slot as u32);
    binary::write_u32le(frame, task.split as u32);
    binary::write_u32le(frame, task.bytes.len as u32);
    write_stdout(frame[..]);
    write_stdout(task.bytes[..]);
    return true;
}

fn controller(rules: const u8[:], payload: const u8[:]) {
    loop {
        var cmd: u8[>..] = [];
        if !read_stdin(cmd, 3) { break; }
        assert(cmd.len == 3);
        let realm = cmd[1] as i64;
        let value = cmd[2] as i64;
        var reply: u8[>..] = [];
        if cmd[0] == 's' {
            let id = submit_transfer(realm, rules, payload);
            binary::write_u32le(reply, id as u32);
        } else if cmd[0] == 'c' {
            cancel_transfer(realm, value);
        } else {
            assert(cmd[0] == 'f' && value < OUTBOUND_LIMIT && transfer_slots[value].id != 0);
            let done = finish_transfer(value);
            binary::write_u32le(reply, done.id as u32);
            binary::write_u32le(reply, done.realm as u32);
        }
        binary::write_u32le(reply, transfer_count as u32);
        write_stdout(reply[..]);
        flush_stdout();
    }
    assert(transfer_count == 0);
}

fn process_tasks() {
    loop {
        var frame: u8[>..] = [];
        if !read_stdin(frame, 12) { return; }
        assert(frame.len == 12);
        let slot = binary::u32le(frame[..], 0) as i64;
        let split = binary::u32le(frame[..], 4) as i64;
        let size = binary::u32le(frame[..], 8) as i64;
        assert(slot < OUTBOUND_LIMIT && split <= size && size <= 65536);
        var bytes: u8[>..] = [];
        assert(ddhost::exact(bytes, size));
        var result: u8[>..] = [];
        transfer_one(slot, bytes[split..], bytes[..split], result);
        var reply: u8[>..] = [];
        binary::write_u32le(reply, result.len as u32);
        write_stdout(reply[..]);
        write_stdout(result[..]);
        flush_stdout();
    }
}
