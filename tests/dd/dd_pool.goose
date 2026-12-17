// Test host for the real DD queue. Only this controller uses the pipe.
import std;
import os;
import binary;
import worker_host;
import fallback;
import slots;

fn main() {
    var mode: u8[>..] = [];
    ddhost::mode(mode);
    assert((mode[..] == "goose-coded" || mode[..] == "goose-debian") && arg_count() == 25);
    var rules: u8[>..] = [];
    var payload: u8[>..] = [];
    arg(2, rules);
    arg(3, payload);
    loop {
        var cmd: u8[>..] = [];
        if !read_stdin(cmd, 3) { break; }
        assert(cmd.len == 3);
        let realm = cmd[1] as i64;
        var reply: u8[>..] = [];
        if cmd[0] == 's' || cmd[0] == 'x' {
            var request: u8[>..] = [];
            request.append(payload[..]);
            if cmd[0] == 'x' { request.resize(65536, ' '); }
            let id = submit_transfer(realm, rules[..], request[..]);
            request.clear();
            binary::write_u32le(reply, id as u32);
        } else if cmd[0] == 'c' {
            cancel_transfer(realm, cmd[2] as i64);
        } else {
            assert(cmd[0] == 'f');
            let done = qget<TransferResult>();
            let active = finish_transfer(done.slot);
            assert(active.id > 0);
            binary::write_u32le(reply, active.id as u32);
            binary::write_u32le(reply, active.realm as u32);
            binary::write_u32le(reply, done.slot as u32);
            binary::write_u32le(reply, done.bytes.len as u32);
            reply.append(done.bytes[..]);
        }
        binary::write_u32le(reply, transfer_count as u32);
        write_stdout(reply[..]);
        flush_stdout();
    }
    stop_transfers();
    assert(transfer_count == 0);
}
