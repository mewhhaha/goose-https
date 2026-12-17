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


def observe(entry):
    from event_loop import replace
    import test_snapshot
    test_snapshot.observe(entry)
    text = entry.read_text()
    # At a recycled public socket index, submit one old encoder completion
    # through the real queue. It must never release or write the newer socket.
    for old, new in [
        ("fn admit_fetch(", """var old_socket: i64 = -1;
var old_index: i64 = -1;
var injected = false;
fn admit_fetch("""),
        ("    assert(slot >= 0);\n    g_fetch.idle_since", """    assert(slot >= 0);
    if !injected && cidx == old_index {
        assert(old_socket >= 0 && old_socket != g_pool.conns[cidx].handle);
        assert(reserve_encoding());
        g_encoding.pending += 1;
        var late = Encoded { slot:ENCODE_END, conn:cidx, handle:old_socket, .. };
        late.wire.append("late bytes");
        assert(qput(late));
        injected = true;
        dd_notify();
    }
    g_fetch.idle_since"""),
        ("        if !live { continue; }", r'''        if !live {
            if done.wire[..] == "late bytes" {
                assert(injected && conn.active && conn.handle != done.handle);
                write_stderr("stale rejected\n");
            }
            continue;
        }
        if old_socket < 0 { old_socket = done.handle; old_index = done.conn; }'''),
        ("                finish_turn(lane,io,out,e);", r'''                if lane != SYNC_LANE {
                    var line: u8[>..] = [];
                    format(line,"turn ",lane," ",key," ",if budget > 0 { 1 } else { 0 },"\n");
                    if turn_cancelled { assert(budget == 0); write_stderr("retired\n"); }
                    write_stderr(line[..]);
                }
                finish_turn(lane,io,out,e);'''),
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
    ]:
        text = replace(text, old, new)
    entry.write_text(text)


def verify(ev, binary, directory):
    data = [random.Random(i).randbytes(32768) for i in range(6)]
    with tempfile.TemporaryFile() as log:
        with ev.server(binary, b"", 13, cwd=directory, stderr=log) as (port, result):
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
        log.seek(0)
        events = log.read().splitlines()
        print("isolation events", events, flush=True)
        assert events.count(b"stale rejected") == events.count(b"bad size") == events.count(b"retired") == 1
        assert events.count(b"grew") == 4
        turns = [tuple(map(int, e.split()[1:])) for e in events if e.startswith(b"turn ")]
        assert len(turns) == 13
        a, b = turns[0][1], turns[6][1]
        assert a != b and turns[:6] == [(0,a,0)] + [(0,a,1)]*5
        assert turns[6:10] == [(1,b,1),(1,a,1),(1,b,1),(0,a,0)]
        assert turns[10:] == [(0,a,1),(0,a,1),(1,b,1)]
        assert events.count(b"init") == 8, events  # two startup, two before warm, three switches, post-cancel
        assert result[0].cancelled == 1 and result[0].parallel >= 3
        print("ok poisoned tail, refused inconsistent image, per-turn reset, realm switch, stale handle, cancellation")


def main():
    if not __debug__:
        raise SystemExit("assertions required")
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", required=True, choices=("fast", "release"))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        work = Path(tmp)
        ev, entry, _ = shared(work)
        observe(entry)
        binary = compile_server(args.profile, entry, "isolation")
        subprocess.run(["/usr/bin/python3", "-B", Path(__file__).with_name("images.py"),
                        entry.parent, work, "--isolation"], check=True)
        verify(ev, binary, work)


if __name__ == "__main__":
    main()
