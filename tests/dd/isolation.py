"""D13. Probe only the shared staged Scriptw store, never timed traffic."""
import argparse
from pathlib import Path
import os
import random
import socket
import struct
import subprocess
import tempfile
import time
import zlib

from server_build import shared, compile_server, BUILD


def native_probe(entry):
    from event_loop import replace
    # Only the disposable driver sees the injected bad size and poison.
    # Inspect all discarded pages before restoring their no-access mapping.
    driver = entry.parent/"guest/driver.goose"
    text = replace(driver.read_text(), "let D_IMAGE:", "var refused = false;\nlet D_IMAGE:")
    text = replace(text, "        let saved = load(h+D_SIZE);", r"""        if !refused && size > load(h+D_SIZE) {
            refused = true;
            save(h+D_SIZE,size+1);
            write_stderr("bad size\n");
        }
        let saved = load(h+D_SIZE);""")
    text = replace(text, "            if advise(mem+saved,size-saved,4) != 0 || protect(mem+saved,size-saved,0) != 0 { return -1; }",
                   r"""            assert((size-saved)%65536 == 0 && saved > 0);
            var pos = mem+saved;
            while pos < mem+size { save(pos,0x12345678); pos += 8; }
            if advise(mem+saved,size-saved,4) != 0 { return -1; }
            pos = mem+saved;
            while pos < mem+size { assert(load(pos) == 0); pos += 8; }
            if protect(mem+saved,size-saved,0) != 0 { return -1; }
            write_stderr("grew\n");""")
    driver.write_text(text)
    marker = '        let init = script_call(eng,s,io,"dd_init",empty);'
    entry.write_text(replace(entry.read_text(), marker, '        write_stderr("init\\n");\n'+marker))


def observe(entry, *, native=False):
    from event_loop import replace
    import test_snapshot
    if native:
        native_probe(entry)
    else:
        test_snapshot.observe(entry)
    text = entry.read_text()
    # At a recycled public socket index, submit one old encoder completion
    # through the real queue. It must never release or write the newer socket.
    changes = [
        ("fn issue_encode(", """var old_socket: i64 = -1;
var old_index: i64 = -1;
var old_sid: i64 = 0;
var injected = false;
fn issue_encode("""),
        ("        work.sid = encode_serial;", """        work.sid = encode_serial;
        if !injected && old_index == work.conn && old_socket != work.handle {
            assert(old_socket >= 0 && old_sid > 0 && old_sid != work.sid);
            // One stale socket with the right serial and one stale serial
            // with the right socket. Neither may consume the new credit.
            var late = Encoded { sid:work.sid, slot:work.slot, conn:work.conn, handle:old_socket, .. };
            late.wire.append("late bytes");
            assert(qput(late));
            late.sid = old_sid;
            late.handle = work.handle;
            assert(qput(late));
            injected = true;
            dd_notify();
        }"""),
        ("        if !accept_encoded(done) { continue; }", """        if !accept_encoded(done) {
            assert(injected && done.wire[..] == "late bytes" && g_encoding.pending > 0);
            let live_conn = g_pool.conns[done.conn];
            assert(live_conn.active && live_conn.handle != old_socket);
            if done.sid == old_sid {
                assert(done.handle == live_conn.handle);
                write_stderr("serial rejected\\n");
            } else {
                assert(done.handle == old_socket);
                write_stderr("stale rejected\\n");
            }
            continue;
        }
        if old_socket < 0 { old_socket = done.handle; old_index = done.conn; old_sid = done.sid; }"""),
        ("                finish_turn(lane,io,out,e);", r'''                if lane != SYNC_LANE {
                    var line: u8[>..] = [];
                    format(line,"turn ",lane," ",key," ",if budget > 0 { 1 } else { 0 },"\n");
                    if turn_cancelled { assert(budget == 0); write_stderr("retired\n"); }
                    write_stderr(line[..]);
                }
                finish_turn(lane,io,out,e);'''),
    ]
    if not native:
        changes += dense_probe()
    for old, new in changes:
        text = replace(text, old, new)
    entry.write_text(text)


def dense_probe():
    return [
        ("    let mem = s.mems[0];\n    let bytes = (image.len as u64)*4;", r'''    let mem = s.mems[0];
    let bytes = (image.len as u64)*4;
    // Exercise a real refusal once per process, before the shared probe
    // poisons or regrows pages. No mutated Store is eligible for reuse.
    if image.len < s.fast_mem0.len && !refused {
        refused = true;
        s.total_mem_bytes += 1;
        write_stderr("bad size\n");
    }'''),
        ("fn restore_private_image(", "var refused = false;\nfn restore_private_image("),
    ]


def verify(ev, binary, directory, *, native=False):
    data = [random.Random(i).randbytes(32768) for i in range(6)]
    # Two successful A turns will already be resident after cancellation.
    # Fill the remaining budget, then require a new Store on the next A.
    limit = 1024 if native else 64
    count = 13 + limit
    with tempfile.TemporaryFile() as log:
        with ev.server(binary, b"", count, cwd=directory, stderr=log) as (port, result):
            def get(name):
                assert ev.read(port, "ok", host=name+".example.com") == name.encode()

            for raw in data[:5]:
                wire = ev.read(port, "bulk", encoding="gzip", body=raw)
                assert zlib.decompress(wire, 31) == raw*8
            get("fixture")
            with ev.request(port, "bulk", "gzip", data[-1], slow=True) as stalled:
                with ev.response(stalled) as reply:
                    assert reply.read(1)
                    for name in ("other", "fixture", "other"):
                        get(name)
                    stalled.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            until = time.monotonic()+4
            while b"retired\n" not in os.pread(log.fileno(), 8192, 0):
                assert time.monotonic() < until, os.pread(log.fileno(),8192,0)
                time.sleep(.01)
            get("fixture")
            get("fixture")
            get("other")
            for _ in range(limit-2):
                get("fixture")
            # No new initialization is allowed until the boundary.
            assert os.pread(log.fileno(), 65536, 0).splitlines().count(b"init") == 8
            get("fixture")
            assert os.pread(log.fileno(), 65536, 0).splitlines().count(b"init") == 9
            get("other")
        log.seek(0)
        events = log.read().splitlines()
        print("isolation events", events[:24], "...", events[-7:], flush=True)
        assert events.count(b"serial rejected") == events.count(b"stale rejected") == events.count(b"bad size") == events.count(b"retired") == 1
        if native:
            assert events.count(b"opened") == events.count(b"closed") == 6
        assert events.count(b"grew") == 4
        turns = [tuple(map(int, e.split()[1:])) for e in events if e.startswith(b"turn ")]
        assert len(turns) == count
        a, b = turns[0][1], turns[6][1]
        assert a != b and turns[:6] == [(0,a,0)] + [(0,a,1)]*5
        assert turns[6:10] == [(1,b,1),(1,a,1),(1,b,1),(0,a,0)]
        assert turns[10:13] == [(0,a,1),(0,a,1),(1,b,1)]
        assert turns[13:] == [(0,a,1)]*(limit-1) + [(1,b,1)]
        assert events.count(b"init") == 9
        print("ok isolated Store retirement after", limit, "successful turns")
        assert result[0].cancelled == 1 and result[0].parallel >= 3
        print("ok poisoned tail, refused inconsistent image, per-turn reset, realm switch, stale handle, cancellation")


def main():
    if not __debug__:
        raise SystemExit("assertions required")
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", required=True, choices=("fast", "release"))
    parser.add_argument("--native-guest", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        work = Path(tmp)
        if args.native_guest:
            from native_guest import compile_host
            ev, entry, binary = compile_host(work, args.profile, lambda path: observe(path, native=True),
                                             isolation=True)
        else:
            ev, entry, _ = shared(work)
            observe(entry)
            binary = compile_server(args.profile, entry, "isolation")
        subprocess.run(["/usr/bin/python3", "-B", Path(__file__).with_name("images.py"),
                        entry.parent, work, "--isolation"], check=True)
        verify(ev, binary, work, native=args.native_guest)


if __name__ == "__main__":
    main()
