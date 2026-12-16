// Supervisor-owned eventfds. Workers observe cancellation but never clear
// another slot's state. Only the owner drains it when reassigning a slot.
fn http_cancel_set(slot: i64, value: i64) {
    let fd = ddhost::cancel_fd(slot);
    if value == 0 { assert(linux::drain(fd) == 0); }
    else { assert(linux::notify(fd) == 0); }
}

fn dd_notify() { assert(linux::notify(ddhost::option(8, 2147483647)) == 0); }

// The single-exchange driver closes its socket before returning a result.
fn http_close() {}

// L13 permits 65,536 packed bytes including packet metadata. Keep 4 KiB
// in reserve. No partial JSON or replay if a completed response cannot fit.
fn bound_result(done: TransferResult&) {
    if done.bytes.len > 61440 {
        done.bytes.clear();
        done.bytes.append("{\"error\":\"result exceeds queue limit\"}");
    }
}
